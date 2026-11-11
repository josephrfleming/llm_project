"""Bounded manifest IO. Candidate paths never select controller resources."""

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat

MAX_FILES = 512
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
FORBIDDEN_PARTS = {"build", "data", "experiments", ".git", ".venv", "__pycache__",
                   "credentials", "secrets", "private_keys"}
ALLOWED_TOPS = {"src", "schemas", "tests", "docs", "README.md", "pyproject.toml"}


class PreflightError(ValueError):
    """Nothing may dispatch after a preparation identity/boundary failure."""


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def identity(value):
    return digest(encoded(value))


def write_json(path, value):
    path.write_bytes(encoded(value))


def relative_name(name, *, application=False):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_./-]+", name):
        raise PreflightError("invalid manifest path")
    path = PurePosixPath(name)
    if not path.parts or path.is_absolute() or path.as_posix() != name or any(p in {"", ".", ".."} for p in path.parts):
        raise PreflightError("noncanonical or escaping manifest path: " + name)
    if application:
        if path.parts[0] not in ALLOWED_TOPS or FORBIDDEN_PARTS.intersection(path.parts):
            raise PreflightError("prohibited snapshot dependency: " + name)
        if path.suffix in {".pyc", ".pyo", ".pem", ".key", ".sqlite", ".db"}:
            raise PreflightError("prohibited dependency type: " + name)
    return path


def plain_directory(path):
    path = Path(os.path.abspath(path))
    for parent in [*reversed(path.parents), path]:
        if parent.is_symlink():
            raise PreflightError("symlink directory: " + str(parent))
    if not path.is_dir():
        raise PreflightError("directory missing: " + str(path))
    return path


def read_file(root, name, *, expected=None, application=False):
    """Open each ancestor/leaf without following links; bound bytes on that FD."""
    parts = relative_name(name, application=application).parts
    root = plain_directory(root)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = following
        leaf = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            info = os.fstat(leaf)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_BYTES:
                raise PreflightError("bounded regular file required: " + name)
            chunks = bytearray()
            while len(chunks) <= MAX_FILE_BYTES:
                block = os.read(leaf, min(65536, MAX_FILE_BYTES + 1 - len(chunks)))
                if not block:
                    break
                chunks.extend(block)
            if len(chunks) > MAX_FILE_BYTES:
                raise PreflightError("dependency exceeds byte bound: " + name)
            raw = bytes(chunks)
        finally:
            os.close(leaf)
    except OSError as error:
        raise PreflightError("missing, symlinked or unreadable dependency: " + name) from error
    finally:
        os.close(fd)
    if expected is not None and digest(raw) != expected:
        raise PreflightError("dependency hash mismatch: " + name)
    if application and re.search(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----", raw):
        raise PreflightError("private signing material is not a snapshot input")
    return raw


def snapshot(root):
    """Strict file/link inventory: no bytecode/cache or other file exclusions."""
    root = plain_directory(root)
    result = {}
    paths = []
    def traversal_error(error):
        raise PreflightError("unreadable verification inventory: " + str(error.filename)) from error
    for parent, directories, files in os.walk(root, followlinks=False, onerror=traversal_error):
        paths.extend(Path(parent)/name for name in directories + files)
    for path in sorted(paths):
        name = path.relative_to(root).as_posix()
        if path.is_symlink():
            result[name] = {"type": "symlink", "target": str(path.readlink())}
        elif path.is_file():
            result[name] = {"sha256": digest(path.read_bytes()),
                            "mode": stat.S_IMODE(path.stat().st_mode), "size": path.stat().st_size}
    return result


def changed(before, after):
    return [{"path": p, "before": before.get(p), "after": after.get(p)}
            for p in sorted(before.keys() | after.keys()) if before.get(p) != after.get(p)]
