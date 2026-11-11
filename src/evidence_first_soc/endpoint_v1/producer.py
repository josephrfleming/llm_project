"""Finite command-to-segment adapter. No workload, transport, or source authentication."""
import argparse
import os
from pathlib import Path
import selectors
import signal
import subprocess
import time

from .handoff import ApprovedSource, Segment, digest, encoded, local_file, publish
from .adapter import strict_object


_now = time.monotonic


class DeadlineExceeded(TimeoutError):
    def __init__(self, phase):
        self.phase = phase
        super().__init__('producer deadline exceeded during ' + phase)


def command_for_budget(argv, remaining):
    """Shorten only the runbook's exact privileged timeout wrapper, never filters."""
    prefix = ['sudo', '-n', '/usr/bin/timeout', '--preserve-status',
              '--signal=INT', '--kill-after=5s', '35s']
    argv = list(argv)
    if argv[:1] == ['sudo']:
        if argv[:7] != prefix:
            raise ValueError('unsupported privileged command wrapper')
        duration = min(35, remaining - 5)
        if duration <= 0:
            raise DeadlineExceeded('startup')
        argv[6] = f'{duration:.9f}s'
    return argv


def termination(process):
    """Confirm the owned command and its original process group; never scan others."""
    if process is None:
        return dict(confirmed=False, command_returncode=None, owned_group='not-started')
    status = process.poll()
    try:
        os.killpg(process.pid, 0)
    except ProcessLookupError:
        group = 'gone'
    except PermissionError:
        group = 'present-or-inaccessible'
    else:
        group = 'present-or-inaccessible'
    return dict(confirmed=status is not None and group == 'gone',
                command_returncode=status, owned_group=group)


def capture(parent, source, segment_id, argv, *, seconds=45, ready_seconds=20,
            max_bytes=65536, max_records=16, max_record_bytes=8192,
            max_log_bytes=65536, shutdown_seconds=5, started_at=None):
    # The single timer starts at function entry, including validation and file setup.
    begin = _now() if started_at is None else started_at
    if not argv or not (0 < ready_seconds <= min(20, seconds) and seconds <= 45) or not 0 < shutdown_seconds < seconds or shutdown_seconds > 5:
        raise ValueError('invalid command/time bounds')
    deadline = begin + seconds
    operation_deadline = deadline - shutdown_seconds
    readiness_deadline = min(begin + ready_seconds, operation_deadline)
    term_deadline = operation_deadline + shutdown_seconds / 2
    phase = 'startup'
    process = None
    selector = None
    control_created = False
    renamed = False
    requests = []

    def check(label, end=deadline):
        nonlocal phase
        phase = label
        remaining = end - _now()
        if remaining <= 0:
            raise DeadlineExceeded(label)
        return remaining

    def checked_publish(path, value, label, end=deadline):
        check(label, end)
        publish(path, encoded(value))
        check(label, end)

    def close_resources():
        if selector is not None:
            selector.close()
        if process is not None:
            process.stdout.close()
            process.stderr.close()

    try:
        source = ApprovedSource.model_validate(source)
        template = dict(schema_version='endpoint-segment/1.0.0', publication='COMPLETE',
            source_id=source.source_id, source=source.source, source_profile=source.source_profile,
            boot=source.boot, collector_session=source.collector_session,
            segment_id=segment_id, file='tracee.jsonl', byte_length=1,
            sha256='0' * 64, record_count=1)
        Segment.model_validate(template)
        if not (0 < max_record_bytes <= max_bytes <= 65536 and 0 < max_records <= 16
                and 0 < max_log_bytes <= 65536):
            raise ValueError('invalid byte/record bounds')
        check('startup', operation_deadline)
        parent = Path(parent)
        parent.mkdir(parents=True, exist_ok=True)
        check('startup', operation_deadline)
        partial = parent / (segment_id + '.partial')
        ready = parent / (segment_id + '.ready')
        control = parent / (segment_id + '.control')
        if ready.exists() or partial.exists() or control.exists():
            raise FileExistsError('fresh segment paths required')
        check('startup', operation_deadline)
        partial.mkdir(mode=0o700)
        check('startup', operation_deadline)
        control.mkdir(mode=0o700)
        control_created = True
        checked_publish(control / 'source.json', source.model_dump(mode='json'), 'startup', operation_deadline)
        raw = bytearray()
        logs = bytearray()
        ready_at = None
        selector = selectors.DefaultSelector()
        with (partial / 'tracee.jsonl').open('xb') as output, (control / 'collector.log').open('xb') as log:
            check('startup', readiness_deadline)
            launch_argv = command_for_budget(argv, check('startup', operation_deadline))
            # Retain the controlling terminal/session for sudo's tty-scoped timestamp.
            # Only the newly created command process group is used for signalling.
            process = subprocess.Popen(launch_argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, process_group=0, bufsize=0)
            check('startup', readiness_deadline)
            checked_publish(control / 'argv.json', launch_argv, 'startup', readiness_deadline)
            os.set_blocking(process.stdout.fileno(), False)
            os.set_blocking(process.stderr.fileno(), False)
            selector.register(process.stdout, selectors.EVENT_READ, 'events')
            selector.register(process.stderr, selectors.EVENT_READ, 'logs')
            while selector.get_map():
                end = readiness_deadline if ready_at is None else operation_deadline
                label = 'readiness' if ready_at is None else 'output'
                remaining = check(label, end)
                events = selector.select(min(.05, remaining))
                check(label, end)
                for key, _ in events:
                    check(label, end)
                    try:
                        chunk = os.read(key.fileobj.fileno(), 4096)
                    except BlockingIOError:
                        continue
                    # Preserve returned bytes before checking a slow write/read overrun.
                    if not chunk:
                        selector.unregister(key.fileobj)
                        check(label, end)
                        continue
                    sink, retained, limit = ((output, raw, max_bytes) if key.data == 'events'
                                             else (log, logs, max_log_bytes))
                    remaining = limit - len(retained)
                    prefix = chunk[:remaining]
                    record_overflow = False
                    line_overflow = False
                    if key.data == 'events':
                        available_records = max_records - raw.count(b'\n')
                        if chunk.count(b'\n') > available_records:
                            record_overflow = True
                            cutoff = 0
                            for _ in range(available_records):
                                cutoff = chunk.index(b'\n', cutoff) + 1
                            prefix = prefix[:cutoff]
                        current_length = len(raw.rsplit(b'\n', 1)[-1])
                        accepted_length = 0
                        for part in [p + b'\n' for p in prefix.split(b'\n')[:-1]] + [prefix.split(b'\n')[-1]]:
                            allowance = max_record_bytes - current_length
                            if len(part) > allowance:
                                prefix = prefix[:accepted_length + allowance]
                                line_overflow = True
                                break
                            accepted_length += len(part)
                            current_length = 0 if part.endswith(b'\n') else current_length + len(part)
                    sink.write(prefix); sink.flush(); retained.extend(prefix)
                    if line_overflow:
                        raise ValueError('per-record byte limit; bounded prefix retained')
                    if record_overflow:
                        raise ValueError('record limit; bounded prefix retained')
                    if len(chunk) > remaining:
                        raise ValueError(key.data + ' byte limit; prefix retained')
                    if key.data == 'events':
                        if raw.count(b'\n') > max_records:
                            raise ValueError('record limit')
                        if any(len(line) + 1 > max_record_bytes for line in raw.split(b'\n')[:-1]) or len(raw.rsplit(b'\n', 1)[-1]) > max_record_bytes:
                            raise ValueError('per-record byte limit')
                    else:
                        for line in logs.splitlines():
                            if b'Detect clock timing' in line:
                                raise ValueError('collector clock warning')
                            try:
                                obj = strict_object(line)
                            except ValueError:
                                obj = {}
                            if str(obj.get('L', obj.get('level', ''))).upper() in ('ERROR', 'FATAL', 'PANIC'):
                                raise ValueError('collector error log')
                        if ready_at is None and b'Tracee is ready callback' in logs:
                            check('readiness', readiness_deadline)
                            if process.poll() is not None:
                                raise ValueError('collector exited at readiness')
                            ready_at = _now()
                            checked_publish(control / 'ready.json', dict(ready=True,
                                elapsed_seconds=ready_at-begin,
                                release_deadline_monotonic=readiness_deadline,
                                operation_deadline_monotonic=operation_deadline),
                                'workload-release', readiness_deadline)
                    check(label, end)
            # poll() observes/reaps without an unbounded wait. Wait only if necessary.
            check('termination', operation_deadline)
            status = process.poll()
            if status is None:
                try:
                    status = process.wait(timeout=check('termination', operation_deadline))
                except subprocess.TimeoutExpired as error:
                    raise DeadlineExceeded('termination') from error
                check('termination', operation_deadline)
            observed = termination(process)
            check('termination')
            if not observed['confirmed']:
                raise ValueError('required process termination unconfirmed')
            if status != 0 or ready_at is None:
                raise ValueError('collector failed or never ready')
            check('validation')
            if not raw or not raw.endswith(b'\n'):
                raise ValueError('empty or partial final record')
            for line in raw.split(b'\n')[:-1]:
                check('validation')
                strict_object(line)
                check('validation')
            output.flush(); os.fsync(output.fileno())
            check('validation')
            log.flush(); os.fsync(log.fileno())
            check('validation')
        check('validation')  # Includes potentially slow stream closure.
        manifest = Segment.model_validate(dict(template, byte_length=len(raw),
            sha256=digest(raw), record_count=raw.count(b'\n')))
        check('validation')
        checked_publish(partial / 'manifest.json', manifest.model_dump(mode='json'), 'manifest-publication')
        if ready.exists():
            raise FileExistsError('ready destination exists')
        check('ready-rename')
        partial.rename(ready)
        renamed = True
        check('ready-rename')
        directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            check('directory-sync')
            os.fsync(directory)
            check('directory-sync')
        finally:
            os.close(directory)
        check('resource-close')
        close_resources()
        check('resource-close')
        checked_publish(control / 'completed.json', dict(status='COMPLETE', sha256=digest(raw),
            elapsed_seconds=_now()-begin, elapsed_checkpoint='before completion marker publication',
            producer_budget_seconds=seconds, termination=observed), 'completion-marker')
        # Successful completion is observed only after the final publication returns.
        check('completion')
        return ready
    except BaseException as error:
        failure_phase = phase
        failure_elapsed = _now() - begin
        observed = termination(process)
        if process is not None and not observed['confirmed']:
            for sig, stage_end in ((signal.SIGTERM, term_deadline), (signal.SIGKILL, deadline)):
                observed = termination(process)
                if observed['confirmed']:
                    break
                try:
                    os.killpg(process.pid, sig)
                    requests.append(sig.name)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    requests.append(sig.name + ':permission-denied')
                # Both stages share the original hard deadline. No wait begins at zero.
                if process.poll() is None:
                    remaining = min(stage_end, deadline) - _now()
                    if remaining > 0:
                        try:
                            process.wait(timeout=min(shutdown_seconds / 2, remaining))
                        except subprocess.TimeoutExpired:
                            pass
                observed = termination(process)
            observed = termination(process)
        close_resources()  # No wait, join, or fallback wait in finalization.
        elapsed = _now() - begin
        exceeded = error.phase if isinstance(error, DeadlineExceeded) else (
            failure_phase if failure_elapsed >= seconds else 'cleanup' if elapsed >= seconds else None)
        cleanup = ('not-started' if process is None else 'command-exited' if observed['confirmed']
                   else 'termination-requested-unconfirmed')
        if control_created:
            # Best-effort failure diagnostics may block past the budget. They cannot
            # start collection, release a workload or convert this invocation to success.
            publish(control / 'failed.json', encoded(dict(status='DEADLINE_EXCEEDED' if exceeded else 'FAILED',
                error=str(error), failure_phase=failure_phase, deadline_exceeded_phase=exceeded,
                elapsed_seconds=elapsed, elapsed_checkpoint='before failure diagnostic publication',
                producer_budget_seconds=seconds, cleanup=cleanup, termination=observed,
                shutdown_requests=requests, segment_publication='READY_RENAME_COMPLETED' if renamed else 'NOT_PUBLISHED')))
        raise


def main():
    begin = _now()  # CLI argument/source loading consumes the same lifecycle budget.
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--parent', required=True, type=Path)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--segment-id', required=True)
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    result = capture(args.parent, strict_object(local_file(args.source, 65536)), args.segment_id, command, started_at=begin)
    print(result)


if __name__ == '__main__':
    main()
