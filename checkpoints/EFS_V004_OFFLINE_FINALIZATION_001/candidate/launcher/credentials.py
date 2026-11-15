"""TTY-only input. No environment/key file/CLI credential readers."""
import ctypes
import os
import resource
import select
import signal
import time
import termios
from .state import require

def protect_process():
    require(os.getuid()!=0,'DO_NOT_RUN_AS_ROOT')
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    libc=ctypes.CDLL(None,use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
    libc.prctl.restype = ctypes.c_int
    require(libc.prctl(4,0,0,0,0)==0,'DISABLE_DUMPABILITY_FAILED')
    require(libc.prctl(3,0,0,0,0)==0,'DUMPABILITY_VERIFY_FAILED')
    require(resource.getrlimit(resource.RLIMIT_CORE)==(0,0),'CORE_LIMIT_VERIFY_FAILED')

class PromptInterrupted(BaseException):
    """Ordinary prompt cancellation; carries no input and never resets a grant."""
    def __init__(self, signum):
        self.signum = signum
        super().__init__('PROMPT_INTERRUPTED')


# Cancellation is noted, never raised asynchronously. Python signal exceptions
# can otherwise escape the very first instruction of a finally block (F02-R1).
# Polling bounds idle response without a wakeup fd or changes to the grant/deadline.
_PROMPT_POLL_SECONDS = 0.05


def tty_line(prompt, *, secret=False, limit=4096, deadline_ns=None):
    """TTY-only input; ordinary cancellation is raised only from control flow.

    The temporary handlers remain non-raising through cleanup entry. Pending
    OS signals are delivered to the restored prior handlers only after terminal
    restoration and descriptor close. SIGKILL/failed terminal I/O/native stalls
    are not recoverable guarantees. This function never reads/writes authority.
    """
    cancellation = [None]

    def note_signal(signum, _frame):
        # A reentrant second handler may update the recorded signal, but neither
        # invocation can unwind setup, the read loop, or cleanup. No first-signal
        # ordering claim is made for racing signals.
        cancellation[0] = signum

    def check_cancelled():
        signum = cancellation[0]
        if signum == signal.SIGINT:
            raise KeyboardInterrupt()
        if signum is not None:
            raise PromptInterrupted(signum)

    def remaining():
        if deadline_ns is None:return None
        require(type(deadline_ns) is int,'TERMINAL_DEADLINE_TYPE')
        left=deadline_ns-time.monotonic_ns()
        require(left>0,'TERMINAL_DEADLINE_EXPIRED')
        return left/1_000_000_000

    remaining()  # Expired consumption cannot even open a credential prompt.
    handled = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}
    original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, handled)
    original_handlers = {}
    fd = None
    old = None
    result = None
    try:
        for sig in sorted(handled):
            original_handlers[sig] = signal.getsignal(sig)
            signal.signal(sig, note_signal)
        fd=os.open('/dev/tty',os.O_RDWR|os.O_NOCTTY|os.O_CLOEXEC|os.O_NONBLOCK)
        require(os.isatty(fd),'CONTROLLING_TERMINAL_REQUIRED')
        if secret:
            old=termios.tcgetattr(fd)
            changed=list(old); changed[3] &= ~termios.ECHO
            termios.tcsetattr(fd,termios.TCSAFLUSH,changed)
        signal.pthread_sigmask(signal.SIG_SETMASK, original_mask)
        check_cancelled()
        os.write(fd,prompt.encode('utf-8'))
        raw=bytearray()
        while True:
            check_cancelled()
            wait=remaining()
            wait=_PROMPT_POLL_SECONDS if wait is None else min(wait,_PROMPT_POLL_SECONDS)
            ready,_,_=select.select([fd],[],[],wait)
            check_cancelled()
            remaining()  # A ready event does not authorize a late read.
            if not ready:continue
            try:
                value=os.read(fd,1)
            except BlockingIOError:
                # Readiness can become stale (for example terminal input flush
                # on SIGINT). Never block past cancellation/the absolute deadline.
                continue
            check_cancelled()  # A cancellation coinciding with input cannot return it.
            require(bool(value),'TERMINAL_INPUT_CLOSED')
            if value in (b'\n',b'\r'): break
            raw.extend(value)
            require(len(raw)<=limit,'TERMINAL_INPUT_TOO_LONG')
        result=raw.decode('ascii')
        if secret: require(1<=len(result)<=4096 and all(33<=ord(c)<=126 for c in result),'CREDENTIAL_SHAPE')
        check_cancelled()
    finally:
        # F02-R1 boundary: even BEFORE this mask executes, note_signal cannot
        # raise out of cleanup. Also attempt restoration if masking itself fails.
        try:
            signal.pthread_sigmask(signal.SIG_BLOCK, handled)
        finally:
            try:
                try:
                    if old is not None:
                        termios.tcsetattr(fd,termios.TCSAFLUSH,old)
                        os.write(fd,b'\n')
                finally:
                    if fd is not None:
                        os.close(fd)
            finally:
                try:
                    # Note already-pending unblocked cancellation before handing
                    # signal ownership back. Do not consume/drop pending signals,
                    # including ones blocked by the caller before prompt entry.
                    pending = signal.sigpending() & (handled - original_mask)
                    if pending and cancellation[0] is None:
                        cancellation[0] = min(pending)
                finally:
                    try:
                        for sig, handler in original_handlers.items():
                            signal.signal(sig, handler)
                    finally:
                        signal.pthread_sigmask(signal.SIG_SETMASK, original_mask)
    # Signals at successful/timeout/error cleanup entry never bypass restoration.
    # A signal observed before the ownership handoff also prevents normal return.
    check_cancelled()
    return result
