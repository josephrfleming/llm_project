"""Private write-once store. Call inside a supervised filesystem worker."""

import hashlib
import json
import os
import re
import stat


class _PersistenceRefused(OSError):
    pass


_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}", re.ASCII)
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


def _validate_name(name):
    if not _NAME.fullmatch(name):
        raise _PersistenceRefused("invalid evidence name")


class _EvidenceStore:
    def __init__(self, parent_fd, attempt):
        _validate_name(attempt)
        self.fd = None
        self.inventory = {}
        self.identities = {}
        self.failed = False
        self.sealed = False
        fd = None
        try:
            os.mkdir(attempt, 0o700, dir_fd=parent_fd)
            fd = os.open(attempt, _DIR_FLAGS, dir_fd=parent_fd)
            info = os.fstat(fd)
            if stat.S_IMODE(info.st_mode) != 0o700:
                raise _PersistenceRefused("attempt directory mode")
            os.fsync(parent_fd)
            self.fd = fd
        except OSError as error:
            if fd is not None:
                os.close(fd)
            raise _PersistenceRefused("attempt initialization failed") from error

    def __enter__(self):
        return self

    def __exit__(self, *_):
        os.close(self.fd)
        self.fd = None

    def _publish(self, name, data):
        _validate_name(name)
        if len(data) > 524288:
            raise _PersistenceRefused("artifact exceeds store bound")
        staging = ".stage-" + name
        fd = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _FILE_FLAGS, 0o600, dir_fd=self.fd)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
                raise _PersistenceRefused("invalid staging file")
            if os.write(fd, data) != len(data):
                raise _PersistenceRefused("short write")
            os.fsync(fd)
            os.link(staging, name, src_dir_fd=self.fd, dst_dir_fd=self.fd, follow_symlinks=False)
            final_fd = os.open(name, os.O_RDONLY | _FILE_FLAGS, dir_fd=self.fd)
            try:
                final = os.fstat(final_fd)
                if not stat.S_ISREG(final.st_mode) or not os.path.samestat(info, final):
                    raise _PersistenceRefused("published identity mismatch")
                digest = hashlib.sha256(data).hexdigest()
                readback = bytearray()
                while len(readback) <= len(data):
                    chunk = os.read(final_fd, min(16384, len(data) - len(readback) + 1))
                    if not chunk:
                        break
                    readback.extend(chunk)
                if len(readback) != len(data) or hashlib.sha256(readback).hexdigest() != digest:
                    raise _PersistenceRefused("readback mismatch")
                current = os.stat(staging, dir_fd=self.fd, follow_symlinks=False)
                if not os.path.samestat(info, current):
                    raise _PersistenceRefused("staging identity mismatch")
                os.unlink(staging, dir_fd=self.fd)
                os.fsync(self.fd)
                self.identities[name] = (final.st_dev, final.st_ino)
                return {"bytes": len(data), "sha256": digest}
            finally:
                os.close(final_fd)
        finally:
            os.close(fd)

    def write(self, name, data):
        if self.failed or self.sealed or name == "manifest.json":
            raise _PersistenceRefused("store closed to writes")
        try:
            self.inventory[name] = self._publish(name, data)
        except OSError as error:
            self.failed = True
            raise _PersistenceRefused(f"artifact durability unverified: {name}") from error

    def _verify_current(self, name, expected):
        fd = os.open(name, os.O_RDONLY | _FILE_FLAGS, dir_fd=self.fd)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_nlink != 1 or info.st_size != expected["bytes"]
                    or (info.st_dev, info.st_ino) != self.identities[name]):
                raise _PersistenceRefused("final file identity, type or length mismatch")
            digest = hashlib.sha256()
            remaining = expected["bytes"]
            while remaining:
                chunk = os.read(fd, min(16384, remaining))
                if not chunk:
                    raise _PersistenceRefused("short final readback")
                digest.update(chunk)
                remaining -= len(chunk)
            current = os.stat(name, dir_fd=self.fd, follow_symlinks=False)
            if (os.read(fd, 1) or digest.hexdigest() != expected["sha256"]
                    or not os.path.samestat(info, current) or current.st_size != info.st_size
                    or current.st_ctime_ns != info.st_ctime_ns):
                raise _PersistenceRefused("final readback mismatch")
        finally:
            os.close(fd)

    def finalize(self, expected):
        if self.failed or self.sealed:
            raise _PersistenceRefused("store closed to finalization")
        try:
            if set(self.inventory) != set(expected) or set(os.listdir(self.fd)) != set(expected):
                raise _PersistenceRefused("manifest coverage mismatch")
            for name, entry in self.inventory.items():
                self._verify_current(name, entry)
            payload = json.dumps({"files": self.inventory, "excluded": ["manifest.json"]}, sort_keys=True)
            receipt = self._publish("manifest.json", payload.encode("utf-8"))
            self.sealed = True
            return receipt
        except OSError as error:
            self.failed = True
            raise _PersistenceRefused("manifest durability unverified") from error
