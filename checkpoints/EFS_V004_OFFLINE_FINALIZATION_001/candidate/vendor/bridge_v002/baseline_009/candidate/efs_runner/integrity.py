"""Source pins and exclusive scratch-only artifacts."""
import os
import stat
from pathlib import Path
from . import ROOT, BASELINE, SCRATCH
from efs_integration.common import require, digest, sha, json_bytes, load_json

BASELINE_PIN = 'c33269f144426de0f969f7768259aae2b43af9490f825ac6693bf32d387f296f'

def inventory(root):
    result = {}
    for p in sorted(root.rglob('*')):
        st = p.lstat()
        require(not stat.S_ISLNK(st.st_mode), 'SOURCE_SYMLINK')
        if stat.S_ISDIR(st.st_mode):
            require(p.name != '__pycache__', 'SOURCE_CACHE')
            continue
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, 'SOURCE_SPECIAL_OR_HARDLINK')
        require(p.suffix != '.pyc', 'SOURCE_BYTECODE')
        raw = p.read_bytes()
        result[p.relative_to(root).as_posix()] = {'bytes': len(raw), 'sha256': sha(raw)}
    return result

def baseline_pin():
    inv = load_json((BASELINE / 'PACKAGE_INVENTORY.json').read_bytes())
    require(digest(inv) == BASELINE_PIN, 'BASELINE_INVENTORY_PIN')
    actual = inventory(BASELINE)
    require(len(actual) == 69 and set(actual) == set(inv['files']) | {'PACKAGE_INVENTORY.json'}, 'BASELINE_MEMBERS')
    require(all(actual[n] == p for n, p in inv['files'].items()), 'BASELINE_BYTES')
    return BASELINE_PIN

def checked(path):
    p = Path(path)
    require(p.is_absolute() and '..' not in p.parts, 'ABSOLUTE_NORMAL_PATH_REQUIRED')
    require(p.is_relative_to(SCRATCH) and p != SCRATCH, 'SCRATCH_OUTPUT_REQUIRED')
    for item in (p, *p.parents):
        require(not item.is_symlink(), 'PATH_SYMLINK')
    require(not any(part.upper().startswith(('EFS_BOUNDED_', 'EFS_EMPIRICAL_', 'EFS_AGENTDOJO_', 'RD020')) for part in p.parts), 'HISTORICAL_NAMESPACE')
    return p

def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def new_directory(path):
    p = checked(path)
    p.mkdir(mode=0o700)
    sync_directory(p.parent)
    return p

def write_exclusive(path, raw):
    p = checked(path)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            require(count > 0, 'SHORT_WRITE_ZERO')
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    sync_directory(p.parent)

def write_json(path, value):
    write_exclusive(path, json_bytes(value) + b'\n')

def read_file(path, limit=16*1024*1024):
    p = checked(path)
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size <= limit, 'ARTIFACT_FILE')
        raw = bytearray()
        while len(raw) <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        require(len(raw) <= limit, 'ARTIFACT_SIZE')
        after = os.fstat(fd)
        signature = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        require(signature(st) == signature(after) == signature(p.lstat()) and len(raw) == st.st_size, 'ARTIFACT_CHANGED')
        return bytes(raw)
    finally:
        os.close(fd)
