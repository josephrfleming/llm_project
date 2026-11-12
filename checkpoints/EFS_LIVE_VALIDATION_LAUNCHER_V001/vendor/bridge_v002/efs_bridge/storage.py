"""Bounded immutable files and an LF-framed durable event journal.

Lineage: the accepted 009 journal/storage design, adapted under a new namespace.
No baseline module or path boundary is monkeypatched. A complete visible record
after failed fsync is inspectable; its visibility does not prove stable storage.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat

ROOT = Path(__file__).resolve().parents[1]
SCRATCH = ROOT / "scratch"
MAX_EVENT = 2 * 1024 * 1024
MAX_JOURNAL = 128 * 1024 * 1024
MAX_EVENTS = 8192
EVENT_SCHEMA = "efs-bridge-event/1"
ZERO_HASH = "0" * 64


class StorageError(ValueError):
    """A deterministic validation rejection; the exception text is its code."""


def _require(condition, code):
    if not condition:
        raise StorageError(code)


def _json_value(value, depth=0):
    _require(depth <= 128, "JSON_DEPTH")
    if value is None or type(value) in (str, int, bool):
        return
    if type(value) is float:
        _require(math.isfinite(value), "JSON_NONFINITE")
        return
    if type(value) is list:
        for item in value:
            _json_value(item, depth + 1)
        return
    if type(value) is dict:
        _require(all(type(key) is str for key in value), "JSON_KEY_TYPE")
        for item in value.values():
            _json_value(item, depth + 1)
        return
    raise StorageError("JSON_VALUE_TYPE")


def canonical(value):
    """Compact sorted UTF-8 JSON; no nonfinite values or implicit coercions."""
    try:
        _json_value(value)
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    except StorageError:
        raise
    except (ValueError, TypeError, RecursionError, OverflowError, UnicodeError):
        raise StorageError("JSON_INVALID") from None


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def _parse(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            _require(key not in result, "JSON_DUPLICATE_KEY")
            result[key] = value
        return result

    def constant(_):
        raise StorageError("JSON_NONFINITE")

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                           parse_constant=constant)
        canonical(value)
        return value
    except StorageError:
        raise
    except (ValueError, TypeError, RecursionError, OverflowError, UnicodeError):
        raise StorageError("JSON_INVALID") from None


def _path(value, *, writable=False):
    path = Path(value)
    _require(path.is_absolute() and ".." not in path.parts, "ABSOLUTE_NORMAL_PATH_REQUIRED")
    _require(path.is_relative_to(ROOT) and path != ROOT, "PACKAGE_PATH_REQUIRED")
    if writable:
        _require(path.is_relative_to(SCRATCH) and len(path.relative_to(SCRATCH).parts) >= 2,
                 "RUN_FILE_REQUIRED")
    return path


def _open_child_directory(parent_fd, name):
    before = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    _require(not stat.S_ISLNK(before.st_mode), "PATH_SYMLINK")
    _require(stat.S_ISDIR(before.st_mode), "PATH_NOT_DIRECTORY")
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    after = os.fstat(fd)
    if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
        os.close(fd)
        raise StorageError("DIRECTORY_CHANGED")
    return fd


def _open_directory(path):
    """Walk every absolute ancestor with directory descriptors and NOFOLLOW."""
    path = Path(path)
    _require(path.is_absolute() and ".." not in path.parts, "ABSOLUTE_NORMAL_PATH_REQUIRED")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name in path.parts[1:]:
            child = _open_child_directory(fd, name)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def new_run_directory(path):
    """Exclusively create a direct child of scratch; never follow a link."""
    path = _path(path)
    _require(path.parent == SCRATCH and path.name not in ("", ".", ".."),
             "DIRECT_SCRATCH_CHILD_REQUIRED")
    parent_fd = _open_directory(ROOT)
    scratch_fd = None
    try:
        try:
            os.mkdir("scratch", mode=0o700, dir_fd=parent_fd)
        except FileExistsError:
            pass
        else:
            os.fsync(parent_fd)
        scratch_fd = _open_child_directory(parent_fd, "scratch")
        os.mkdir(path.name, mode=0o700, dir_fd=scratch_fd)
        os.fsync(scratch_fd)
        child = _open_child_directory(scratch_fd, path.name)
        os.close(child)
    finally:
        if scratch_fd is not None:
            os.close(scratch_fd)
        os.close(parent_fd)
    return path


def _full_write(fd, raw):
    view = memoryview(raw)
    while view:
        count = os.write(fd, view)
        _require(type(count) is int and 0 < count <= len(view), "INVALID_WRITE_COUNT")
        view = view[count:]


def write_json(path, value):
    """Exclusive immutable JSON file inside an existing safe scratch run."""
    path = _path(path, writable=True)
    raw = canonical(value) + b"\n"
    _require(len(raw) <= MAX_JOURNAL, "ARTIFACT_SIZE")
    parent_fd = _open_directory(path.parent)
    fd = None
    try:
        fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=parent_fd)
        _full_write(fd, raw)
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.fsync(parent_fd)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent_fd)


def _signature(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
            value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def read_bytes(path, limit=MAX_JOURNAL):
    """Read a bounded regular package file; reject links and changing bytes."""
    path = _path(path)
    _require(type(limit) is int and 0 <= limit <= MAX_JOURNAL, "READ_LIMIT")
    parent_fd = _open_directory(path.parent)
    fd = None
    try:
        before_path = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
        _require(not stat.S_ISLNK(before_path.st_mode), "PATH_SYMLINK")
        _require(stat.S_ISREG(before_path.st_mode) and before_path.st_nlink == 1,
                 "ARTIFACT_NOT_REGULAR")
        _require(before_path.st_size <= limit, "ARTIFACT_SIZE")
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=parent_fd)
        before = os.fstat(fd)
        _require(_signature(before) == _signature(before_path), "ARTIFACT_CHANGED")
        raw = bytearray()
        while len(raw) <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        _require(len(raw) <= limit, "ARTIFACT_SIZE")
        after = os.fstat(fd)
        after_path = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
        _require(_signature(before) == _signature(after) == _signature(after_path)
                 and len(raw) == before.st_size, "ARTIFACT_CHANGED")
        return bytes(raw)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent_fd)


def read_json(path, limit=MAX_JOURNAL):
    return _parse(read_bytes(path, limit))


class Journal:
    """One new journal. Any failed append permanently poisons and closes it."""
    def __init__(self, path, run_id):
        self.path = _path(path, writable=True)
        _require(type(run_id) is str and 1 <= len(run_id.encode("utf-8")) <= 128,
                 "RUN_ID")
        self.run_id = run_id
        self.sequence = 0
        self.previous = ZERO_HASH
        self.size = 0
        self.failed = False
        self.fd = None
        parent_fd = _open_directory(self.path.parent)
        try:
            self.fd = os.open(self.path.name,
                              os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                              0o600, dir_fd=parent_fd)
            os.fsync(self.fd)
            os.fsync(parent_fd)
        except BaseException:
            self.failed = True
            self.close()
            raise
        finally:
            os.close(parent_fd)

    def append(self, kind, data):
        _require(not self.failed and self.fd is not None, "JOURNAL_POISONED")
        try:
            _require(type(kind) is str and 1 <= len(kind.encode("utf-8")) <= 128,
                     "EVENT_KIND")
            _require(type(data) is dict, "EVENT_DATA")
            _require(self.sequence < MAX_EVENTS, "JOURNAL_EVENT_LIMIT")
            body = {"schema": EVENT_SCHEMA, "run_id": self.run_id,
                    "sequence": self.sequence, "kind": kind, "data": data,
                    "previous_sha256": self.previous}
            event = {**body, "sha256": digest(body)}
            encoded = canonical(event)
            _require(len(encoded) <= MAX_EVENT, "JOURNAL_EVENT_SIZE")
            raw = encoded + b"\n"
            _require(self.size + len(raw) <= MAX_JOURNAL, "JOURNAL_SIZE")
            _full_write(self.fd, raw)
            os.fsync(self.fd)
        except BaseException:
            self.failed = True
            self.close()
            raise
        self.sequence += 1
        self.previous = event["sha256"]
        self.size += len(raw)
        return _parse(encoded)

    def close(self):
        if self.fd is not None:
            fd, self.fd = self.fd, None
            os.close(fd)


def read_journal(path, run_id):
    """Validate every LF-committed event; only a final unframed tail is partial."""
    _require(type(run_id) is str and 1 <= len(run_id.encode("utf-8")) <= 128, "RUN_ID")
    raw = read_bytes(path, MAX_JOURNAL)
    parts = raw.split(b"\n")
    tail = parts[-1]
    _require(len(tail) <= MAX_EVENT, "JOURNAL_TAIL_SIZE")
    _require(len(parts) - 1 <= MAX_EVENTS, "JOURNAL_EVENT_LIMIT")
    events = []
    previous = ZERO_HASH
    keys = {"schema", "run_id", "sequence", "kind", "data", "previous_sha256", "sha256"}
    for index, line in enumerate(parts[:-1]):
        _require(len(line) <= MAX_EVENT, "JOURNAL_EVENT_SIZE")
        event = _parse(line)
        _require(type(event) is dict and set(event) == keys, "JOURNAL_EVENT_KEYS")
        _require(event["schema"] == EVENT_SCHEMA and type(event["run_id"]) is str
                 and event["run_id"] == run_id and type(event["sequence"]) is int
                 and event["sequence"] == index, "JOURNAL_EVENT_IDENTITY")
        _require(type(event["kind"]) is str and 1 <= len(event["kind"].encode("utf-8")) <= 128
                 and type(event["data"]) is dict, "JOURNAL_EVENT_DATA")
        _require(type(event["previous_sha256"]) is str and event["previous_sha256"] == previous
                 and type(event["sha256"]) is str
                 and re.fullmatch(r"[0-9a-f]{64}", event["sha256"]) is not None,
                 "JOURNAL_CHAIN")
        body = {key: value for key, value in event.items() if key != "sha256"}
        _require(event["sha256"] == digest(body), "JOURNAL_CHAIN")
        previous = event["sha256"]
        events.append(event)
    return {"events": events, "incomplete_tail": bool(tail), "tail_bytes": len(tail),
            "last_sha256": previous, "byte_sha256": hashlib.sha256(raw).hexdigest()}
