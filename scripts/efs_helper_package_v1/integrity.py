"""Detached package inventory: byte identity and runtime ownership are distinct."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def name(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_./+-]+', value):
        raise ValueError('invalid package path')
    p = PurePosixPath(value)
    if p.is_absolute() or p.as_posix() != value or any(x in ('', '.', '..') for x in p.parts):
        raise ValueError('escaping/noncanonical package path')
    return p


def directory(root):
    root = Path(os.path.abspath(root))
    for p in [*reversed(root.parents), root]:
        if p.is_symlink():
            raise ValueError('symlink package ancestor')
    if not root.is_dir():
        raise ValueError('package directory missing')
    return root


def read(root, relative, expected=None, maximum=128 * 1024**2):
    root = directory(root)
    parts = name(relative).parts
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        leaf = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            info = os.fstat(leaf)
            if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
                raise ValueError('bounded regular package file required')
            result = bytearray()
            while len(result) <= maximum:
                raw = os.read(leaf, min(1024 * 1024, maximum + 1 - len(result)))
                if not raw:
                    break
                result.extend(raw)
            if len(result) > maximum:
                raise ValueError('package file exceeds bound')
        finally:
            os.close(leaf)
    finally:
        os.close(fd)
    raw = bytes(result)
    if expected is not None and sha(raw) != expected:
        raise ValueError('package input hash mismatch: ' + relative)
    return raw


def inventory(root):
    root = directory(root)
    if stat.S_IMODE(root.lstat().st_mode) != 0o755:
        raise ValueError('unexpected payload root permissions')
    records = {}
    def fail(error):
        raise error
    for parent, dirs, files in os.walk(root, followlinks=False, onerror=fail):
        for leaf in sorted(dirs + files):
            p = Path(parent) / leaf
            rel = str(p.relative_to(root))
            name(rel)
            info = p.lstat()
            if stat.S_ISDIR(info.st_mode):
                records[rel] = dict(type='directory', size=0, sha256=None, mode='0755')
                if stat.S_IMODE(info.st_mode) != 0o755:
                    raise ValueError('unexpected directory permissions')
            elif stat.S_ISREG(info.st_mode):
                raw = read(root, rel)
                records[rel] = dict(type='regular', size=len(raw), sha256=sha(raw), mode='0644')
                if stat.S_IMODE(info.st_mode) != 0o644:
                    raise ValueError('unexpected file permissions')
            else:
                raise ValueError('symlink/special package file rejected: ' + rel)
    return records


def verify(root, manifest, expected_manifest_sha256):
    """Caller supplies the independently pinned detached manifest, never the worker."""
    raw = read(Path(manifest).absolute().parent, Path(manifest).name)
    if sha(raw) != expected_manifest_sha256:
        raise ValueError('detached manifest identity mismatch')
    value = json.loads(raw)
    if value['schema_version'] != 'efs-helper-package-manifest/1':
        raise ValueError('unsupported package manifest')
    records = value['files']
    destinations = [v['destination'] for v in records]
    if len(destinations) != len(set(destinations)) or len(records) > 8192:
        raise ValueError('duplicate/unbounded package destinations')
    expected = {}
    for record in records:
        rel = str(name(record['destination']))
        if record['owner'] != 'root' or record['group'] != 'root':
            raise ValueError('invalid intended package ownership')
        expected[rel] = {k: record[k] for k in ('type', 'size', 'sha256', 'mode')}
    if inventory(root) != expected:
        raise ValueError('missing/modified/unlisted package contents')
    return value


def protected_tree(root, *, expected_uid=0):
    """Stat-only layout check; injectable expected UID is offline verification only."""
    root = directory(root)
    for p in [*reversed(root.parents), root]:
        s = p.lstat()
        if s.st_uid != expected_uid or s.st_mode & 0o022:
            raise ValueError('unprotected installation ancestor')
    for p in root.rglob('*'):
        s = p.lstat()
        if (not (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode))
                or s.st_uid != expected_uid or s.st_mode & 0o022):
            raise ValueError('unprotected package ownership')
