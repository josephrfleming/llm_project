"""Private bounded capture for a caller-owned, already launched child."""

import hashlib
import os
import selectors
import signal
import time
from dataclasses import dataclass

from ._supervision import _CleanupDeadline


@dataclass(frozen=True)
class _Stream:
    prefix: bytes
    eof: bool
    overflow: bool
    cap: int

    def receipt(self):
        digest = hashlib.sha256(self.prefix).hexdigest()
        complete = self.eof and not self.overflow
        return {
            "captured_bytes": len(self.prefix),
            "captured_sha256": digest,
            "cap": self.cap,
            "eof": self.eof,
            "truncated": self.overflow,
            "complete": complete,
            "full_bytes": len(self.prefix) if complete else None,
            "full_sha256": digest if complete else None,
        }


@dataclass(frozen=True)
class _Capture:
    stdout: _Stream
    stderr: _Stream
    status: str
    returncode: int | None
    started: float
    ended: float
    termination_requests: tuple[str, ...]
    timed_out: bool

    @property
    def parser_eligible(self):
        return (
            self.status == "COMPLETED"
            and self.returncode == 0
            and not self.stderr.prefix
            and all(s.eof and not s.overflow for s in (self.stdout, self.stderr))
        )


def _capture_owned(child, *, started, deadline, response_cap, remaining_bytes, cleanup=None):
    """Pipes and wait rights must be exclusive; child must lead its own session.

    Leave the leader unreaped until done signaling so its group number cannot
    be reused. An unresolved group after termination is reported as uncertain.
    """
    cap = min(response_cap, remaining_bytes)
    if not 0 <= cap <= 524288 or child.pid <= 1:
        raise ValueError("invalid capture binding")
    cutoff = min(started + 4, deadline - 5)
    if cleanup is None:
        cleanup = _CleanupDeadline(cutoff, deadline - 4)
    buffers = [bytearray(), bytearray()]
    eof = [False, False]
    overflow = [False, False]
    requests = []
    returncode = None
    status = "COMPLETION_UNKNOWN"
    timed_out = False
    pipes = (child.stdout, child.stderr)

    def leader_exited():
        return os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None

    group_owned = False
    selector = None
    try:
        selector = selectors.DefaultSelector()
        if os.getsid(child.pid) != child.pid or os.getpgid(child.pid) != child.pid:
            raise ValueError("child does not own its session and process group")
        group_owned = True
        for index, pipe in enumerate(pipes):
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, index)

        def pump(until, cleaning=False):
            while time.monotonic() < until:
                if all(eof[i] or (cleaning and overflow[i]) for i in range(2)) and leader_exited():
                    if not cleaning:
                        cleanup.begin()
                    return True
                if time.monotonic() >= until:
                    return False
                for key, _ in selector.select(max(0, min(0.02, until - time.monotonic()))):
                    if time.monotonic() >= until:
                        return False
                    index = key.data
                    available = cap - sum(map(len, buffers))
                    try:
                        data = os.read(key.fd, min(16384, available + 1))
                    except BlockingIOError:
                        continue
                    if not data:
                        eof[index] = True
                        selector.unregister(key.fileobj)
                        continue
                    buffers[index].extend(data[:available])
                    if len(data) > available:
                        overflow[index] = True
                        if not cleaning:
                            cleanup.begin()
                        selector.unregister(key.fileobj)
                        if not cleaning:
                            return False
            return False

        complete = pump(cutoff)
        cleanup_cutoff = cleanup.begin()
        if complete:
            if time.monotonic() < cleanup_cutoff:
                group_owned = False
                returncode = child.poll()
            if returncode is not None:
                status = "COMPLETED"
        else:
            timed_out = not any(overflow)
            pending = (signal.SIGTERM, signal.SIGKILL)
            # EOF and waitability together permit reaping without further signals.
            for sig in pending:
                if time.monotonic() >= cleanup_cutoff:
                    break
                if all(eof[i] or overflow[i] for i in range(2)) and leader_exited():
                    break
                if time.monotonic() >= cleanup_cutoff:
                    break
                requests.append(sig.name)
                try:
                    os.killpg(child.pid, sig)
                except ProcessLookupError:
                    pass
                wait_until = cleanup_cutoff
                if sig == signal.SIGTERM:
                    wait_until = min(cleanup_cutoff, time.monotonic() + 0.25)
                if pump(wait_until, cleaning=True):
                    break
            if time.monotonic() < cleanup_cutoff and leader_exited():
                if time.monotonic() < cleanup_cutoff:
                    group_owned = False
                    returncode = child.poll()
            status = "TERMINATION_UNCERTAIN"
            if returncode is not None and all(eof) and not requests:
                status = "TIMED_OUT" if timed_out else "COMPLETION_UNKNOWN"
    except (OSError, ValueError):
        status = "TERMINATION_UNCERTAIN"
        cleanup_cutoff = cleanup.begin()
        if group_owned and time.monotonic() < cleanup_cutoff:
            if "SIGKILL" not in requests:
                requests.append("SIGKILL")
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except OSError:
                    pass
            while time.monotonic() < cleanup_cutoff:
                try:
                    returncode = child.poll()
                except (OSError, ValueError):
                    break
                if returncode is not None:
                    break
                time.sleep(max(0, min(0.005, cleanup_cutoff - time.monotonic())))
    finally:
        cleanup_cutoff = cleanup.begin()
        for pipe in pipes:
            if time.monotonic() >= cleanup_cutoff:
                break
            if pipe is not None:
                try:
                    pipe.close()
                except (OSError, ValueError):
                    status = "TERMINATION_UNCERTAIN"
        if selector is not None and time.monotonic() < cleanup_cutoff:
            try:
                selector.close()
            except (OSError, ValueError):
                status = "TERMINATION_UNCERTAIN"
    ended = time.monotonic()
    if ended >= cleanup_cutoff:
        status = "TERMINATION_UNCERTAIN"
    elif status == "COMPLETED" and ended >= cutoff:
        status = "TIMED_OUT"
        timed_out = True
    return _Capture(
        *(_Stream(bytes(buffers[i]), eof[i], overflow[i], cap) for i in range(2)),
        status, returncode, started, ended, tuple(requests), timed_out,
    )
