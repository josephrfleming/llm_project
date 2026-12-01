"""Private deadline ownership and single-operation supervision."""

import queue
import threading
import time
from dataclasses import dataclass, field


@dataclass(frozen=True)
class _Deadline:
    started: float = field(default_factory=time.monotonic)

    @property
    def end(self):
        return self.started + 120

    @property
    def issue_end(self):
        return self.end - 5

    @property
    def storage_end(self):
        return self.end - 4


class _CleanupDeadline:
    """Publish the first cleanup cutoff to the acquisition supervisor."""

    def __init__(self, observation_end, storage_end, reserve=1):
        self._nominal_end = min(observation_end + reserve, storage_end)
        self.reserve = reserve
        self.actual = None
        self.changed = threading.Event()

    @property
    def end(self):
        return self._nominal_end if self.actual is None else self.actual

    def begin(self):
        # Only the acquisition worker enters cleanup.
        if self.actual is None:
            self.actual = min(self._nominal_end, time.monotonic() + self.reserve)
            self.changed.set()
        return self.actual


class _OperationRefused(RuntimeError):
    def __init__(self, operation, state, worker=None):
        super().__init__(f"{operation}: {state}")
        self.record = {"operation": operation, "state": state, "worker": worker}


def _supervise(operation, cutoff, work):
    """The worker owns its operation. A returned timeout never implies cancellation."""
    cleanup = cutoff if isinstance(cutoff, _CleanupDeadline) else None

    def end():
        return cleanup.end if cleanup is not None else cutoff

    if time.monotonic() >= end():
        raise _OperationRefused(operation, "NOT_STARTED_DEADLINE")
    result = queue.Queue(maxsize=1)

    def run():
        try:
            if time.monotonic() >= end():
                raise _OperationRefused(operation, "NOT_STARTED_DEADLINE")
            value = work()
        except BaseException as error:
            result.put((time.monotonic(), False, error))
        else:
            result.put((time.monotonic(), True, value))
        finally:
            if cleanup is not None:
                cleanup.changed.set()

    worker = threading.Thread(target=run, name=operation, daemon=True)
    worker.start()
    try:
        if cleanup is None:
            finished, success, value = result.get(timeout=max(0, end() - time.monotonic()))
        else:
            while True:
                cleanup.changed.clear()
                try:
                    finished, success, value = result.get_nowait()
                    break
                except queue.Empty:
                    remaining = end() - time.monotonic()
                    if remaining <= 0:
                        raise
                    cleanup.changed.wait(remaining)
    except queue.Empty:
        raise _OperationRefused(operation, "COMPLETION_UNKNOWN", worker.ident) from None
    worker.join(timeout=max(0, end() - time.monotonic()))
    if worker.is_alive():
        raise _OperationRefused(operation, "COMPLETION_UNKNOWN", worker.ident)
    if finished >= end() or time.monotonic() >= end():
        raise _OperationRefused(operation, "COMPLETED_LATE", worker.ident)
    if not success:
        raise _OperationRefused(operation, "FAILED") from value
    return value
