"""Deterministic C01 schedules on a fresh PTY, with synthetic input only.

Invoked in an isolated subprocess by test_i06_preservation. No authority store,
credential lookup, launcher transition, or network exchange is used.
"""
import inspect
import json
import os
from pathlib import Path
import signal
import sys
import termios
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from launcher import credentials


def probe(schedule, signame):
    targets = {
        'before_pending_snapshot': 'pending = signal.sigpending()',
        'after_pending_snapshot': 'if pending and cancellation[0] is None:',
        'after_final_check': 'return result',
    }
    lines, first = inspect.getsourcelines(credentials.tty_line)
    matches = [first + i for i, line in enumerate(lines)
               if line.strip().startswith(targets[schedule])]
    if len(matches) != 1:
        raise ValueError('I06_PROBE_SOURCE_BOUNDARY_CHANGED')
    target = matches[0]
    sig = getattr(signal, signame)
    master, slave = os.openpty()
    original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
    handled = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}
    original_handlers = {s: signal.getsignal(s) for s in handled}
    delivered, descriptors, injections = [], [], []
    real_write = os.write
    result = None
    outcome = None

    def prior_handler(signum, _frame):
        delivered.append(int(signum))  # Deliberately non-raising caller handler.

    def open_prompt(*_args):
        fd = os.dup(slave)
        descriptors.append(fd)
        return fd

    def write_prompt(fd, data):
        count = real_write(fd, data)
        if data == b'I06 synthetic prompt: ':
            real_write(master, b'SYNTHETIC_ONLY\n')
        return count

    def trace(frame, event, _arg):
        if (event == 'line' and frame.f_code is credentials.tty_line.__code__
                and frame.f_lineno == target and not injections):
            injections.append({'line': target,
                'mask': sorted(int(s) for s in signal.pthread_sigmask(signal.SIG_BLOCK, set())),
                'echo_at_injection': bool(termios.tcgetattr(slave)[3] & termios.ECHO)})
            os.kill(os.getpid(), sig)
        return trace

    try:
        signal.pthread_sigmask(signal.SIG_UNBLOCK, handled)
        for s in handled:
            signal.signal(s, prior_handler)
        sys.settrace(trace)
        try:
            with patch.object(credentials.os, 'open', side_effect=open_prompt), \
                    patch.object(credentials.os, 'write', side_effect=write_prompt):
                result = credentials.tty_line('I06 synthetic prompt: ', secret=True)
            outcome = 'RETURNED'
        except credentials.PromptInterrupted:
            outcome = 'PromptInterrupted'
        except KeyboardInterrupt:
            outcome = 'KeyboardInterrupt'
        finally:
            sys.settrace(None)
        closed = []
        for fd in descriptors:
            try:
                os.fstat(fd)
            except OSError:
                closed.append(True)
            else:
                closed.append(False)
        return {'schedule': schedule, 'signal': signame, 'injections': injections,
            'outcome': outcome, 'synthetic_value_returned': result == 'SYNTHETIC_ONLY',
            'prior_handler_deliveries': delivered, 'descriptors_closed': closed,
            'echo_restored': bool(termios.tcgetattr(slave)[3] & termios.ECHO),
            'handlers_restored_to_caller': all(signal.getsignal(s) is prior_handler for s in handled),
            'mask_restored_to_caller': not (signal.pthread_sigmask(signal.SIG_BLOCK, set()) & handled),
            'authority_accessed': False, 'input_provenance': 'AUTHORED_SYNTHETIC_PTY_INPUT',
            'limitation': 'DETERMINISTIC_SCHEDULE_NOT_A_NATURAL_FAILURE_RATE'}
    finally:
        sys.settrace(None)
        for s, handler in original_handlers.items():
            signal.signal(s, handler)
        signal.pthread_sigmask(signal.SIG_SETMASK, original_mask)
        os.close(master)
        os.close(slave)


if __name__ == '__main__':
    print(json.dumps(probe(*sys.argv[1:]), sort_keys=True))
