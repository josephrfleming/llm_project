"""No-follow, exclusive durable local governance records; never delete/reset."""
import os
import stat
from pathlib import Path
from .storage import _open_directory, _open_child_directory, _full_write, _parse, canonical, _signature

LIMIT=2*1024*1024

def require(ok, code):
    if not ok: raise ValueError(code)

class StateStore:
    def __init__(self, path):
        self.path=Path(path)
        require(self.path.is_absolute() and '..' not in self.path.parts, 'STATE_ABSOLUTE_PATH')

    def create(self):
        # Walk from /; any symlink is rejected. Only missing ancestors are made.
        fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            for part in self.path.parts[1:]:
                try: os.mkdir(part,0o700,dir_fd=fd)
                except FileExistsError: pass
                else: os.fsync(fd)
                child=_open_child_directory(fd,part)
                os.close(fd); fd=child
            s=os.fstat(fd)
            require(s.st_uid==os.getuid() and (stat.S_IMODE(s.st_mode)&0o777)==0o700,'STATE_PRIVATE_OWNER_REQUIRED')
        finally: os.close(fd)
        return self

    # Inherited setgid on a private directory does not grant group access.
    def directory(self):
        fd=_open_directory(self.path)
        s=os.fstat(fd)
        if s.st_uid!=os.getuid() or (stat.S_IMODE(s.st_mode)&0o777)!=0o700:
            os.close(fd); raise ValueError('STATE_PRIVATE_OWNER_REQUIRED')
        return fd

    @staticmethod
    def name(name):
        require(type(name) is str and name.endswith('.json') and '/' not in name and '\\' not in name
                and name not in ('.','..') and len(name)<100,'STATE_RECORD_NAME')

    def exists(self,name):
        self.name(name)
        try: fd=self.directory()
        except FileNotFoundError: return False
        try:
            try: os.stat(name,dir_fd=fd,follow_symlinks=False)
            except FileNotFoundError: return False
            return True  # Even a corrupt/link marker blocks reuse.
        finally: os.close(fd)

    def write(self,name,value):
        self.name(name)
        raw=canonical(value)+b'\n'
        require(len(raw)<=LIMIT,'STATE_RECORD_LIMIT')
        parent=self.directory(); fd=None
        try:
            fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=parent)
            _full_write(fd,raw); os.fsync(fd)
            os.close(fd); fd=None; os.fsync(parent)
        finally:
            if fd is not None: os.close(fd)
            os.close(parent)
        return value

    def read(self,name):
        self.name(name); parent=self.directory(); fd=None
        try:
            s=os.stat(name,dir_fd=parent,follow_symlinks=False)
            require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.getuid()
                    and stat.S_IMODE(s.st_mode)==0o600 and s.st_size<=LIMIT,'STATE_FILE_UNSAFE')
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
            require(_signature(os.fstat(fd))==_signature(s),'STATE_FILE_CHANGED')
            raw=bytearray()
            while len(raw)<=LIMIT:
                chunk=os.read(fd,min(65536,LIMIT+1-len(raw)))
                if not chunk:break
                raw.extend(chunk)
            require(len(raw)==s.st_size and _signature(os.fstat(fd))==_signature(s)
                    and _signature(os.stat(name,dir_fd=parent,follow_symlinks=False))==_signature(s),'STATE_FILE_CHANGED')
            return _parse(bytes(raw))
        finally:
            if fd is not None: os.close(fd)
            os.close(parent)
