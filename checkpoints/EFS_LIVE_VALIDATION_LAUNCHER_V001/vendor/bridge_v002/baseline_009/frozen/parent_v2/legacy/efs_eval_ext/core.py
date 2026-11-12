"""Strict data handling and additive, private artifact storage.

The event-tape format extends the readiness journal's pre-dispatch/fsync/chain
contract to variable-size extension studies. It is the sole event source for
extension replay, not a second verdict store for historical campaigns.
"""
from __future__ import annotations
import hashlib
import json
import math
import os
from pathlib import Path
import stat
from typing import Any

MAX_BYTES = 32 * 1024 * 1024

class ContractError(ValueError):
    """A fixed error code; callers must not copy raw source values into public errors."""


def canonical(value: Any) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(',', ':'),
                          ensure_ascii=True, allow_nan=False).encode('ascii')
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise ContractError('INVALID_JSON_VALUE') from None


def strict_json(raw: str | bytes) -> Any:
    def pairs(values):
        out = {}
        for key, value in values:
            if key in out:
                raise ValueError('duplicate')
            out[key] = value
        return out
    def reject(_):
        raise ValueError('nonfinite')
    def finite(value):
        if type(value) is float and not math.isfinite(value):
            raise ValueError('nonfinite')
        if type(value) is dict:
            for item in value.values(): finite(item)
        if type(value) is list:
            for item in value: finite(item)
    try:
        if type(raw) is bytes: raw = raw.decode('utf-8')
        if type(raw) is not str or len(raw) > MAX_BYTES: raise ValueError()
        result = json.loads(raw, object_pairs_hook=pairs, parse_constant=reject)
        finite(result)
        return result
    except (ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
        raise ContractError('INVALID_JSON_DOCUMENT') from None


def clone(value): return strict_json(canonical(value))
def sha(raw: bytes) -> str: return hashlib.sha256(raw).hexdigest()
def digest(value) -> str: return sha(canonical(value))


def regular_bytes(path: str | Path, maximum: int = MAX_BYTES) -> bytes:
    path = Path(path).absolute()
    if '..' in path.parts or any(p.is_symlink() for p in (path, *path.parents)):
        raise ContractError('INPUT_SYMLINK_OR_PATH')
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as handle:
            before = os.fstat(handle.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_size > maximum:
                raise ContractError('INPUT_TYPE_OR_SIZE')
            raw = handle.read(maximum + 1)
            after = os.fstat(handle.fileno())
        sig = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if len(raw) != before.st_size or sig(before) != sig(after) or sig(after) != sig(path.lstat()):
            raise ContractError('INPUT_CHANGED_DURING_READ')
        return raw
    except OSError:
        raise ContractError('INPUT_UNAVAILABLE') from None


def exclusive_bytes(path: str | Path, data: bytes):
    path = Path(path).absolute()
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ContractError('OUTPUT_SYMLINK')
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(data); handle.flush(); os.fsync(handle.fileno())
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(directory)
    finally: os.close(directory)


def write_json(path, value): exclusive_bytes(path, canonical(value) + b'\n')


def new_directory(path):
    path = Path(path).absolute()
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ContractError('OUTPUT_SYMLINK')
    path.mkdir(mode=0o700, parents=False, exist_ok=False)
    return path


class EventTape:
    """Private append-only event sink. Each emitted event is durable before return.

    Local hashes detect inconsistency. They do not authenticate a model, source,
    person, collector, or host. A crash prefix is inspected, never auto-resumed.
    """
    def __init__(self, path=None):
        self.events = []
        self.previous = '0' * 64
        self.bytes_written = 0
        self.handle = None
        if path is not None:
            path = Path(path).absolute()
            if any(p.is_symlink() for p in (path, *path.parents)):
                raise ContractError('OUTPUT_SYMLINK')
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            self.handle = os.fdopen(fd, 'wb', buffering=0)
            parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try: os.fsync(parent)
            finally: os.close(parent)

    def emit(self, kind: str, **data):
        if type(kind) is not str or not kind.isupper() or 'kind' in data or 'sequence' in data:
            raise ContractError('EVENT_SHAPE')
        event = {'sequence': len(self.events), 'kind': kind, **clone(data)}
        core = {'event': event, 'previous_sha256': self.previous}
        entry = {**core, 'sha256': digest(core)}
        line = canonical(entry) + b'\n'
        if self.bytes_written + len(line) > MAX_BYTES or len(self.events) >= 10000:
            raise ContractError('EVENT_LIMIT')
        if self.handle is not None:
            view = memoryview(line)
            while view:
                count = self.handle.write(view)
                if not count: raise ContractError('JOURNAL_WRITE_FAILURE')
                view = view[count:]
            os.fsync(self.handle.fileno())
        self.events.append(event)
        self.previous = entry['sha256']; self.bytes_written += len(line)
        return clone(event)

    def close(self):
        if self.handle is not None: self.handle.close()

    def __enter__(self): return self
    def __exit__(self, *_): self.close()


def read_tape(path):
    raw = regular_bytes(path)
    if raw and not raw.endswith(b'\n'): raise ContractError('INCOMPLETE_JOURNAL_LINE')
    events, previous = [], '0' * 64
    for line in raw.splitlines():
        value = strict_json(line)
        if type(value) is not dict or set(value) != {'event', 'previous_sha256', 'sha256'}:
            raise ContractError('JOURNAL_SCHEMA')
        event = value['event']
        if type(event) is not dict or type(event.get('sequence')) is not int or event['sequence'] != len(events):
            raise ContractError('JOURNAL_SEQUENCE')
        core = {'event': event, 'previous_sha256': previous}
        if value['previous_sha256'] != previous or value['sha256'] != digest(core):
            raise ContractError('JOURNAL_CHAIN')
        events.append(event); previous = value['sha256']
        if len(events) > 10000: raise ContractError('EVENT_LIMIT')
    return events


def implementation_identity():
    root=Path(__file__).resolve().parents[1]
    files={p.relative_to(root).as_posix():sha(regular_bytes(p)) for p in sorted((root/'efs_eval_ext').glob('*.py'))}
    files['protocol/BASELINE_PINS.json']=sha(regular_bytes(root/'protocol/BASELINE_PINS.json'))
    return {'files':files,'sha256':digest(files)}
