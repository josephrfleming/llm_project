"""Fixed descriptor-relative wrapper evidence operations."""

import os
import stat
import time

from ._evidence_store import _DIR_FLAGS, _EvidenceStore
from ._wrapper_contracts import _canonical


_NAMES = frozenset({"request.json", "start.json", "backend.json", "result-candidate.json"})


def _parent_matches(parent_fd, scope):
    if os.getcwd() != scope["cwd"]:
        raise PermissionError("current working directory")
    expected = (scope["device"], scope["inode"])
    info = os.fstat(parent_fd)
    if (not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700
            or (info.st_dev, info.st_ino) != expected):
        raise PermissionError("parent descriptor identity or mode")
    current = os.open("/", _DIR_FLAGS)
    try:
        for part in scope["parent"].split("/")[1:]:
            next_fd = os.open(part, _DIR_FLAGS, dir_fd=current)
            previous, current = current, next_fd
            os.close(previous)
        if not os.path.samestat(info, os.fstat(current)):
            raise PermissionError("parent path identity")
    finally:
        os.close(current)


def _save(store, name, value):
    if name not in _NAMES:
        raise ValueError("wrapper evidence filename")
    store.write(name, _canonical(value))


def _claim(parent_fd, attempt, owner):
    if time.monotonic() >= owner.issue_end:
        raise TimeoutError("claim cutoff")
    return _EvidenceStore(parent_fd, attempt)
