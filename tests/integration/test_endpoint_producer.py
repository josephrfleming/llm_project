"""Offline simulated commands only; all evidence lives under pytest tmp_path."""
import json
import sys

import pytest
from evidence_first_soc.endpoint_v1.producer import capture
from evidence_first_soc.endpoint_v1 import handoff
from evidence_first_soc.endpoint_v1.adapter import Observation, trace_raw
from evidence_first_soc.storage import Store
from test_endpoint_cli import record
from test_endpoint_handoff import approved, RULE


def command(payload, ending=''):
    return [sys.executable, '-c',
        "import os,time; os.write(2,b'Tracee is ready callback\\n'); time.sleep(.03); "
        + 'os.write(1,' + repr(payload) + '); ' + ending]


def test_completion_receiver_replay_exact_bytes(tmp_path):
    row = record(7); row['args'][1]['value'] = '/lab/efs-demo/protected.txt'
    raw = (json.dumps(row, indent=None) + '\n').encode()
    ready = capture(tmp_path / 'inbox', approved(), 'fresh', command(raw))
    assert (ready / 'tracee.jsonl').read_bytes() == raw
    config = handoff.encoded(dict(schema_version='endpoint-inbox-config/1.0.0', sources=[approved()]))
    report = handoff.accept(tmp_path / 'inbox', config, RULE.read_bytes(), handoff.Limits(), Store(tmp_path / 'store'))
    entry = next(e for e in report['entries'] if e['entry'] == 'fresh.ready')
    assert entry['status'] == 'ACCEPTED'
    accepted, routed = handoff.replay_acceptance(entry['acceptance'])
    assert routed['candidates'][0]['routing_decision'] == 'INVESTIGATE'
    assert routed['candidates'][0]['outcome_claim']['status'] == 'SUPPORTED'
    source_root = tmp_path / 'store' / 'endpoint' / accepted.source_key
    assert b''.join(trace_raw(Observation.model_validate(o), source_root)
                    for o in sorted(routed['input']['observations'], key=lambda o:o['raw']['byte_offset'])) == raw
    assert set(p.name for p in ready.iterdir()) == {'manifest.json', 'tracee.jsonl'}
    with pytest.raises(FileExistsError):
        capture(tmp_path / 'inbox', approved(), 'fresh', command(raw))


@pytest.mark.parametrize('payload,ending,options', [
    (b'{}', '', {}),
    (b'{broken}\n', '', {}),
    (b'{}\n', 'raise SystemExit(2)', {}),
    (b'{}\n', 'time.sleep(3)', dict(seconds=.2, ready_seconds=.1, shutdown_seconds=.05)),
    (b'x'*100, '', dict(max_bytes=32, max_record_bytes=32)),
    (b'{}\n'*3, '', dict(max_records=2)),
    (b'x'*40+b'\n', '', dict(max_record_bytes=32)),
    (b'', '', {}),
])
def test_failures_never_publish(tmp_path, payload, ending, options):
    with pytest.raises((ValueError, TimeoutError)):
        capture(tmp_path, approved(), 'fail', command(payload, ending), **options)
    assert not (tmp_path / 'fail.ready').exists()
    assert not (tmp_path / 'fail.partial/manifest.json').exists()
    assert json.loads((tmp_path / 'fail.control/failed.json').read_bytes())['cleanup'] == 'command-exited'
    retained = (tmp_path / 'fail.partial/tracee.jsonl').read_bytes()
    assert len(retained) <= options.get('max_bytes', 65536)
    assert retained.count(b'\n') <= options.get('max_records', 16)


def test_readiness_timeout(tmp_path):
    with pytest.raises(TimeoutError):
        capture(tmp_path, approved(), 'no-ready', [sys.executable, '-c', 'import time;time.sleep(3)'],
                seconds=.3, ready_seconds=.1, shutdown_seconds=.05)
    assert not (tmp_path / 'no-ready.ready').exists()


@pytest.mark.parametrize('log', [b'{"level":"ERROR","message":"synthetic"}\n',
                                b'Detect clock timing synthetic warning\n', b'x'*100])
def test_log_failures(tmp_path, log):
    argv = [sys.executable, '-c', 'import os,time;os.write(2,' + repr(log) + ');time.sleep(.05)']
    with pytest.raises(ValueError):
        capture(tmp_path, approved(), 'bad-log', argv, max_log_bytes=64)
    assert not (tmp_path / 'bad-log.ready').exists()
    assert (tmp_path / 'bad-log.control/collector.log').stat().st_size <= 64


def test_future_verifier_with_synthetic_receipt(tmp_path, monkeypatch, capsys):
    import runpy
    root = tmp_path / 'demo'; root.mkdir()
    row = record(0); row['args'][1]['value'] = '/lab/efs-demo/protected.txt'
    raw = (json.dumps(row)+'\n').encode()
    capture(root/'inbox', approved(), 'fresh-001', command(raw))
    config = handoff.encoded(dict(schema_version='endpoint-inbox-config/1.0.0', sources=[approved()]))
    report = handoff.accept(root/'inbox', config, RULE.read_bytes(), handoff.Limits(), Store(root/'store'))
    # Receiver reports producer control as INCOMPLETE; actual transported inbox contains only ready.
    report['entries'] = [e for e in report['entries'] if e['status'] == 'ACCEPTED']
    (root/'accept.json').write_text(json.dumps(report))
    (root/'watchlist.json').write_bytes(RULE.read_bytes())
    (root/'workload-completed.json').write_text(json.dumps(dict(pid=row['hostProcessId'],
        uid=1000, started_ns=row['timestamp']-1, finished_ns=row['timestamp']+1)))
    monkeypatch.setattr(sys, 'argv', ['verify.py', str(root)])
    from pathlib import Path
    runpy.run_path(str(Path(__file__).parents[2]/'docs/development/fresh-openat/verify.py'))
    result=json.loads(capsys.readouterr().out)
    assert result['outcome']['status'] == 'SUPPORTED'
    assert (root/'recovered.jsonl').read_bytes() == raw


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def advance(self, duration):
        assert duration >= 0
        self.now += duration


class Simulation:
    """No OS process or guest activity. Real output files stay inside tmp_path."""
    def __init__(self, monkeypatch, *, ready_at=2, eof_at=35, exit_at=35,
                 source_delay=0, select_overrun=0, cancellation=None, group_present=False):
        import signal
        from types import SimpleNamespace
        from evidence_first_soc.endpoint_v1 import producer
        self.module = producer
        self.clock = Clock()
        self.waits = []
        self.selects = []
        self.signals = []
        self.launches = []
        self.exit_at = exit_at
        self.group_present = group_present
        self.cancellation = cancellation
        self.select_overrun = select_overrun
        self.events = [(ready_at, 102, b'Tracee is ready callback\n'),
                       (ready_at + .1, 101, b'{}\n')]
        if eof_at is not None:
            self.events += [(eof_at, 101, b''), (eof_at, 102, b'')]
        self.pending = {}
        scenario = self

        class Stream:
            def __init__(self, fd):
                self.fd = fd
                self.closed = False

            def fileno(self):
                return self.fd

            def close(self):
                self.closed = True

        class Process:
            pid = 987654321
            stdout = Stream(101)
            stderr = Stream(102)

            def poll(self):
                return 0 if scenario.exit_at is not None and scenario.clock() >= scenario.exit_at else None

            def wait(self, timeout):
                import subprocess
                assert timeout > 0, 'must not start a zero/negative wait'
                scenario.waits.append((scenario.clock(), timeout))
                if scenario.exit_at is not None and scenario.exit_at <= scenario.clock() + timeout:
                    scenario.clock.advance(max(0, scenario.exit_at - scenario.clock()))
                    return self.poll()
                scenario.clock.advance(timeout)
                raise subprocess.TimeoutExpired('simulated command', timeout)

        class Selector:
            def __init__(self):
                self.mapping = {}

            def register(self, fileobj, mask, data):
                self.mapping[fileobj.fd] = SimpleNamespace(fileobj=fileobj, data=data)

            def unregister(self, fileobj):
                del self.mapping[fileobj.fd]

            def get_map(self):
                return self.mapping

            def select(self, timeout):
                assert 0 < timeout <= .05
                scenario.selects.append((scenario.clock(), timeout))
                if scenario.cancellation is not None:
                    error = scenario.cancellation
                    scenario.cancellation = None
                    raise error
                if scenario.events and scenario.events[0][0] <= scenario.clock() + timeout:
                    when, fd, raw = scenario.events.pop(0)
                    scenario.clock.advance(max(0, when-scenario.clock()))
                    scenario.pending[fd] = raw
                    return [(self.mapping[fd], 1)]
                scenario.clock.advance(timeout)
                if scenario.clock() >= 40 and scenario.select_overrun:
                    scenario.clock.advance(scenario.select_overrun)
                    scenario.select_overrun = 0
                return []

            def close(self):
                self.mapping.clear()

        self.process = Process()

        def popen(argv, **kwargs):
            assert kwargs['process_group'] == 0
            assert 'start_new_session' not in kwargs
            self.launches.append(list(argv))
            return self.process

        def killpg(pid, sig):
            assert pid == self.process.pid  # Never an unrelated group.
            if sig == 0:
                if self.process.poll() is not None and not self.group_present:
                    raise ProcessLookupError
            else:
                assert sig in (signal.SIGTERM, signal.SIGKILL)
                self.signals.append((self.clock(), sig))

        self.real_publish = producer.publish

        def publish(path, raw):
            self.real_publish(path, raw)
            if path.name == 'source.json':
                self.clock.advance(source_delay)

        monkeypatch.setattr(producer, '_now', self.clock)
        monkeypatch.setattr(producer.subprocess, 'Popen', popen)
        monkeypatch.setattr(producer.selectors, 'DefaultSelector', Selector)
        monkeypatch.setattr(producer.os, 'read', lambda fd, size: self.pending.pop(fd))
        monkeypatch.setattr(producer.os, 'set_blocking', lambda fd, value: None)
        monkeypatch.setattr(producer.os, 'killpg', killpg)
        monkeypatch.setattr(producer, 'publish', publish)

    def capture(self, root, argv=None):
        return self.module.capture(root, approved(), 'bounded', argv or ['simulated-collector'])

    def failure(self, root):
        return json.loads((root/'bounded.control/failed.json').read_bytes())


def test_slow_readiness_consumes_original_budget_and_leaves_reserve(tmp_path, monkeypatch):
    sim = Simulation(monkeypatch, ready_at=19, eof_at=None, exit_at=None, source_delay=4)
    with pytest.raises(TimeoutError):
        sim.capture(tmp_path)
    gate = json.loads((tmp_path/'bounded.control/ready.json').read_bytes())
    assert gate['elapsed_seconds'] == 19
    assert gate['release_deadline_monotonic'] == 20
    assert gate['operation_deadline_monotonic'] == 40
    assert sim.waits == [(40, 2.5), (42.5, 2.5)]
    assert sim.clock() == 45
    assert sim.failure(tmp_path)['deadline_exceeded_phase'] == 'output'
    assert all(start + timeout <= 40 for start, timeout in sim.selects)


def test_process_wait_and_shutdown_share_deadlines(tmp_path, monkeypatch):
    sim = Simulation(monkeypatch, eof_at=39, exit_at=None)
    with pytest.raises(TimeoutError):
        sim.capture(tmp_path)
    assert sim.waits == [(39, 1), (40, 2.5), (42.5, 2.5)]
    assert all(start + timeout <= 45 for start, timeout in sim.waits)
    assert sim.failure(tmp_path)['cleanup'] == 'termination-requested-unconfirmed'
    assert not (tmp_path/'bounded.ready').exists()


def test_original_45_plus_5_plus_5_defect_is_rejected(tmp_path, monkeypatch):
    # Simulate scheduling delay returning from select at the hard deadline.
    sim = Simulation(monkeypatch, eof_at=None, exit_at=None, select_overrun=5)
    with pytest.raises(TimeoutError):
        sim.capture(tmp_path)
    assert sim.clock() == 45
    assert sim.waits == []  # Old implementation started two fresh 5s waits here.
    assert sim.failure(tmp_path)['elapsed_seconds'] == 45
    assert not sim.failure(tmp_path)['termination']['confirmed']


def test_late_cleanup_stage_uses_only_remaining_budget(tmp_path, monkeypatch):
    sim = Simulation(monkeypatch, eof_at=None, exit_at=None, select_overrun=4.5)
    with pytest.raises(TimeoutError):
        sim.capture(tmp_path)
    assert sim.waits == [(44.5, .5)]
    assert sim.clock() == 45


@pytest.mark.parametrize('error', [RuntimeError('synthetic I/O exception'), KeyboardInterrupt()])
def test_exception_and_cancellation_cleanup_bounded(tmp_path, monkeypatch, error):
    sim = Simulation(monkeypatch, eof_at=None, exit_at=None, source_delay=3, cancellation=error)
    with pytest.raises(type(error)):
        sim.capture(tmp_path)
    assert sim.waits == [(3, 2.5), (5.5, 2.5)]
    assert sim.clock() == 8
    assert sim.failure(tmp_path)['elapsed_seconds'] == 8
    assert not sim.failure(tmp_path)['termination']['confirmed']
    assert sim.process.stdout.closed and sim.process.stderr.closed


def test_unconfirmed_owned_group_blocks_publication(tmp_path, monkeypatch):
    sim = Simulation(monkeypatch, group_present=True)
    with pytest.raises(ValueError, match='termination unconfirmed'):
        sim.capture(tmp_path)
    assert not (tmp_path/'bounded.ready').exists()
    assert not (tmp_path/'bounded.partial/manifest.json').exists()
    assert sim.failure(tmp_path)['termination']['command_returncode'] == 0
    assert not sim.failure(tmp_path)['termination']['confirmed']


def test_slow_startup_does_not_launch(tmp_path, monkeypatch):
    sim = Simulation(monkeypatch, source_delay=45)
    with pytest.raises(TimeoutError):
        sim.capture(tmp_path)
    assert sim.launches == []
    assert sim.waits == []
    assert sim.failure(tmp_path)['deadline_exceeded_phase'] == 'startup'


def test_privileged_timeout_shortened_without_changing_scope(tmp_path, monkeypatch):
    sim = Simulation(monkeypatch, source_delay=3, ready_at=5)
    argv = ['sudo', '-n', '/usr/bin/timeout', '--preserve-status', '--signal=INT',
            '--kill-after=5s', '35s', '/synthetic/pinned-tracee', '--scope', 'tree=123']
    sim.capture(tmp_path, argv)
    actual = sim.launches[0]
    assert actual[:6] == argv[:6] and actual[7:] == argv[7:]
    assert float(actual[6][:-1]) == 32
    assert json.loads((tmp_path/'bounded.control/argv.json').read_bytes()) == actual
    assert 3 + float(actual[6][:-1]) + 5 == 40
    assert argv[6] == '35s'  # Caller input remains unchanged.


def test_slow_readiness_publication_cannot_release_workload(tmp_path, monkeypatch):
    import runpy
    from pathlib import Path
    sim = Simulation(monkeypatch, ready_at=19.9)

    def delayed_publish(path, raw):
        sim.real_publish(path, raw)
        if path.name == 'ready.json':
            sim.clock.advance(.2)

    monkeypatch.setattr(sim.module, 'publish', delayed_publish)
    with pytest.raises(TimeoutError):
        sim.capture(tmp_path)
    assert sim.failure(tmp_path)['deadline_exceeded_phase'] == 'workload-release'
    assert not (tmp_path/'bounded.ready').exists()
    # Exercise the actual waiting workload locally with a redirected private root
    # and an expired real gate. The os.open trap proves no operation occurs.
    root = tmp_path/'workload-simulation'; control = root/'segments/fresh-001.control'
    control.mkdir(parents=True)
    (control/'ready.json').write_bytes((tmp_path/'bounded.control/ready.json').read_bytes())
    original_path = Path
    monkeypatch.setattr('pathlib.Path', lambda value: root if str(value) == '/home/whitehat/efs-fresh-openat-dev-001' else original_path(value))
    monkeypatch.setattr('time.monotonic', lambda: 20.1)
    opens = []
    monkeypatch.setattr('os.open', lambda *args: opens.append(args) or pytest.fail('expired gate released operation'))
    with pytest.raises(SystemExit, match='release deadline expired'):
        runpy.run_path(str(original_path(__file__).parents[2]/'docs/development/fresh-openat/workload.py'))
    assert opens == []


@pytest.mark.parametrize('stage', ['validation', 'manifest-publication', 'ready-rename', 'completion-marker'])
def test_slow_validation_and_publication_report_overrun(tmp_path, monkeypatch, stage):
    from pathlib import Path
    sim = Simulation(monkeypatch, eof_at=10, exit_at=10)
    if stage == 'validation':
        original = sim.module.strict_object

        def slow_validate(raw):
            value = original(raw)
            if raw == b'{}':
                sim.clock.advance(36)
            return value

        monkeypatch.setattr(sim.module, 'strict_object', slow_validate)
    elif stage == 'ready-rename':
        original = Path.rename

        def slow_rename(path, target):
            result = original(path, target)
            sim.clock.advance(36)
            return result

        monkeypatch.setattr(Path, 'rename', slow_rename)
    else:
        name = 'manifest.json' if stage == 'manifest-publication' else 'completed.json'

        def slow_publish(path, raw):
            sim.real_publish(path, raw)
            if path.name == name:
                sim.clock.advance(36)

        monkeypatch.setattr(sim.module, 'publish', slow_publish)
    with pytest.raises(TimeoutError):
        sim.capture(tmp_path)
    failure = sim.failure(tmp_path)
    assert failure['status'] == 'DEADLINE_EXCEEDED'
    assert failure['deadline_exceeded_phase'] == stage
    assert failure['elapsed_seconds'] == 46
    assert failure['termination']['confirmed']
    assert sim.waits == []
    if stage in ('ready-rename', 'completion-marker'):
        assert failure['segment_publication'] == 'READY_RENAME_COMPLETED'
        assert (tmp_path/'bounded.ready/tracee.jsonl').read_bytes() == b'{}\n'
    else:
        assert failure['segment_publication'] == 'NOT_PUBLISHED'
        assert (tmp_path/'bounded.partial/tracee.jsonl').read_bytes() == b'{}\n'


def test_simulated_normal_completion_records_timing_and_exact_bytes(tmp_path, monkeypatch):
    sim = Simulation(monkeypatch)
    ready = sim.capture(tmp_path)
    assert (ready/'tracee.jsonl').read_bytes() == b'{}\n'
    assert sim.clock() == 35
    complete = json.loads((tmp_path/'bounded.control/completed.json').read_bytes())
    assert complete['elapsed_seconds'] == 35
    assert complete['termination']['confirmed']
    assert not (tmp_path/'bounded.control/failed.json').exists()


def test_cli_timer_origin_is_not_reset_at_capture(tmp_path, monkeypatch):
    sim = Simulation(monkeypatch, ready_at=19, eof_at=None, exit_at=None)
    sim.clock.advance(5)  # Argument/source loading already consumed 5 seconds.
    with pytest.raises(TimeoutError):
        sim.module.capture(tmp_path, approved(), 'bounded', ['simulated'], started_at=0)
    assert sim.clock() == 45
    gate = json.loads((tmp_path/'bounded.control/ready.json').read_bytes())
    assert gate['elapsed_seconds'] == 19
    assert gate['release_deadline_monotonic'] == 20


def test_readiness_at_expired_deadline_does_not_publish_gate(tmp_path, monkeypatch):
    sim = Simulation(monkeypatch, ready_at=20, eof_at=None, exit_at=None)
    with pytest.raises(TimeoutError):
        sim.capture(tmp_path)
    assert not (tmp_path/'bounded.control/ready.json').exists()
    assert not (tmp_path/'bounded.ready').exists()
    assert sim.failure(tmp_path)['deadline_exceeded_phase'] == 'readiness'


def test_slow_cleanup_poll_cannot_start_an_expired_wait(tmp_path, monkeypatch):
    sim = Simulation(monkeypatch, eof_at=None, exit_at=None)
    original = sim.process.poll
    delayed = False

    def poll():
        nonlocal delayed
        if sim.signals and not delayed:
            delayed = True
            sim.clock.advance(5)
        return original()

    monkeypatch.setattr(sim.process, 'poll', poll)
    with pytest.raises(TimeoutError):
        sim.capture(tmp_path)
    assert sim.clock() == 45
    assert sim.waits == []


def test_blocking_publication_error_reports_original_phase(tmp_path, monkeypatch):
    sim = Simulation(monkeypatch, eof_at=10, exit_at=10)

    def publication_error(path, raw):
        if path.name == 'manifest.json':
            sim.clock.advance(36)
            raise OSError('simulated blocking filesystem failure')
        sim.real_publish(path, raw)

    monkeypatch.setattr(sim.module, 'publish', publication_error)
    with pytest.raises(OSError):
        sim.capture(tmp_path)
    failed = sim.failure(tmp_path)
    assert failed['status'] == 'DEADLINE_EXCEEDED'
    assert failed['deadline_exceeded_phase'] == 'manifest-publication'
    assert not (tmp_path/'bounded.ready').exists()


def test_prepared_workload_explicit_zero_mode_without_running_workload():
    """Inspect AST and simulate only the open/close statements; no real file access."""
    import ast
    from pathlib import Path
    from types import SimpleNamespace
    from unittest.mock import Mock

    root = Path(__file__).resolve().parents[2]
    tree = ast.parse((root / 'docs/development/fresh-openat/workload.py').read_text())
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Attribute)
             and isinstance(node.func.value, ast.Name) and node.func.value.id == 'os']
    opens = [node for node in calls if node.func.attr == 'open']
    closes = [node for node in calls if node.func.attr == 'close']
    assert len(opens) == len(closes) == 1
    call = opens[0]
    assert len(call.args) == 3 and not call.keywords
    assert ast.literal_eval(call.args[2]) == 0
    assert isinstance(call.args[1], ast.Attribute)
    assert call.args[1].value.id == 'os' and call.args[1].attr == 'O_RDONLY'
    assert not any(node.func.attr in {'read', 'pread', 'readv'} for node in calls)
    statements = [node for node in tree.body if
                  (isinstance(node, ast.Assign) and node.value is call) or
                  (isinstance(node, ast.Expr) and node.value is closes[0])]
    assert len(statements) == 2
    simulated_os = SimpleNamespace(O_RDONLY=0, open=Mock(return_value=47), close=Mock())
    exec(compile(ast.Module(body=statements, type_ignores=[]), '<simulated-open-close>', 'exec'),
         {'os': simulated_os})
    simulated_os.open.assert_called_once_with(
        '/home/whitehat/efs-fresh-openat-dev-001/private/harmless.txt', 0, 0)
    simulated_os.close.assert_called_once_with(47)
