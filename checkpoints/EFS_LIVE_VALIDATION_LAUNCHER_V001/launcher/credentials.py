"""TTY-only input. No environment/key file/CLI credential readers."""
import ctypes
import os
import resource
import select
import time
import termios
from .state import require

def protect_process():
    require(os.getuid()!=0,'DO_NOT_RUN_AS_ROOT')
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    libc=ctypes.CDLL(None,use_errno=True)
    require(libc.prctl(4,0,0,0,0)==0,'DISABLE_DUMPABILITY_FAILED')

def tty_line(prompt, *, secret=False, limit=4096, deadline_ns=None):
    """Refuse pipes and echo fallbacks. Only read the controlling terminal."""
    def remaining():
        if deadline_ns is None:return None
        require(type(deadline_ns) is int,'TERMINAL_DEADLINE_TYPE')
        left=deadline_ns-time.monotonic_ns()
        require(left>0,'TERMINAL_DEADLINE_EXPIRED')
        return left/1_000_000_000
    remaining()  # Expired consumption cannot even open a credential prompt.
    fd=os.open('/dev/tty' ,os.O_RDWR|os.O_NOCTTY|os.O_CLOEXEC)
    old=None
    try:
        require(os.isatty(fd),'CONTROLLING_TERMINAL_REQUIRED')
        if secret:
            old=termios.tcgetattr(fd)
            changed=termios.tcgetattr(fd); changed[3] &= ~termios.ECHO
            termios.tcsetattr(fd,termios.TCSAFLUSH,changed)
        os.write(fd,prompt.encode('utf-8'))
        raw=bytearray()
        while True:
            wait=remaining()
            if wait is not None:
                ready,_,_=select.select([fd],[],[],wait)
                remaining()  # A ready event does not authorize a late read.
                if not ready:continue
            value=os.read(fd,1)
            require(bool(value),'TERMINAL_INPUT_CLOSED')
            if value in (b'\n',b'\r'): break
            raw.extend(value)
            require(len(raw)<=limit,'TERMINAL_INPUT_TOO_LONG')
        result=raw.decode('ascii')
        if secret: require(1<=len(result)<=4096 and all(33<=ord(c)<=126 for c in result),'CREDENTIAL_SHAPE')
        return result
    finally:
        if old is not None:
            termios.tcsetattr(fd,termios.TCSAFLUSH,old)
            os.write(fd,b'\n')
        os.close(fd)
