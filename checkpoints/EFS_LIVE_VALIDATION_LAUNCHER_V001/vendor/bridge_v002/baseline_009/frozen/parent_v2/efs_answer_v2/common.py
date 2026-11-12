"""Bounded JSON and exclusive file IO. Error messages contain fixed codes only."""
from __future__ import annotations
import hashlib
import json
import math
import os
from pathlib import Path
import stat

MAX_BYTES = 2 * 1024 * 1024

class RevisionError(ValueError):
    pass

def require(ok: bool, code: str) -> None:
    if not ok:
        raise RevisionError(code)

def canonical(value) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                          allow_nan=False).encode('ascii')
    except (TypeError, ValueError, OverflowError, RecursionError):
        raise RevisionError('INVALID_JSON_VALUE') from None

def strict_json(raw):
    def pairs(items):
        out = {}
        for key, val in items:
            require(key not in out, 'DUPLICATE_JSON_KEY')
            out[key] = val
        return out
    def reject(value):
        raise RevisionError('NONFINITE_JSON')
    try:
        require(type(raw) in (str, bytes), 'JSON_INPUT_TYPE')
        require(len(raw) <= MAX_BYTES, 'JSON_SIZE')
        obj = json.loads(raw, object_pairs_hook=pairs, parse_constant=reject)
        require(len(canonical(obj)) <= MAX_BYTES, 'JSON_SIZE')
        return obj
    except (UnicodeError, json.JSONDecodeError, TypeError, OverflowError, RecursionError):
        raise RevisionError('INVALID_JSON_DOCUMENT') from None

def clone(obj):
    return strict_json(canonical(obj))

def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()

def digest(obj) -> str:
    return sha(canonical(obj))

def checked_path(path) -> Path:
    p = Path(path).absolute()
    require('..' not in p.parts and not any(x.is_symlink() for x in (p, *p.parents)), 'UNSAFE_PATH')
    return p

def read_bytes(path, maximum=MAX_BYTES) -> bytes:
    p = checked_path(path)
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as f:
            before = os.fstat(f.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_size <= maximum, 'INPUT_TYPE_OR_SIZE')
            raw = f.read(maximum + 1)
            after = os.fstat(f.fileno())
        sig = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        require(len(raw) == before.st_size and sig(before) == sig(after) == sig(p.lstat()), 'INPUT_CHANGED')
        return raw
    except OSError:
        raise RevisionError('INPUT_UNAVAILABLE') from None

def new_directory(path) -> Path:
    p = checked_path(path)
    try:
        p.mkdir(mode=0o700, parents=False, exist_ok=False)
    except FileExistsError:
        raise RevisionError('OUTPUT_ALREADY_EXISTS_USE_NEW_DIRECTORY') from None
    except OSError:
        raise RevisionError('OUTPUT_DIRECTORY_UNAVAILABLE') from None
    return p

def write_json(path, value) -> None:
    p = checked_path(path)
    raw = json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False).encode('ascii') + b'\n'
    try:
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(raw); f.flush(); os.fsync(f.fileno())
    except FileExistsError:
        raise RevisionError('OUTPUT_FILE_ALREADY_EXISTS') from None
    except OSError:
        raise RevisionError('OUTPUT_WRITE_FAILED') from None
