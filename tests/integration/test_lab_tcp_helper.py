"""Focused helper integration regressions. All privileged/process boundaries are doubles.
Ephemeral TEST-ONLY keys come from the existing authorization fixture.
"""
import json
import os
import signal
import stat
import subprocess
from types import SimpleNamespace

import pytest
from evidence_first_soc.policy import lab_tcp_helper as h, lab_tcp_lifecycle as life
from evidence_first_soc.policy import lab_tcp as lab, lab_tcp_nftables as nft, authorization as auth
import test_lab_tcp as existing
from test_lab_tcp import action, bundle, effects_forbidden, NOW, sign


@pytest.fixture
def helper_action(action):
    a = action
    a.engine = h.HelperEngine(a.journal, lambda: a.current[0], a.backend, a.bundle.store, clock=a.clock)
    return a


class Deployment:
    def check(self): pass


def command(a, operation='APPLY'):
    value = dict(schema_version='lab-tcp-helper-command/1', operation=operation)
    if operation == 'APPLY': value['envelope'] = a.value.model_dump(mode='json')
    elif operation != 'DISABLE': value['use_key'] = lab.key_for(a.value)
    return auth.encoded(value)


def supervised(a, operation, data, *, stopped=True):
    class Reply:
        def __init__(self, *args): pass
        def receive(self, timeout): return data
        def stop(self, timeout): return stopped
    return h.supervise(command(a, operation), h.Budget(5, lambda: 0),
                       process_factory=Reply, deployment=Deployment())


@pytest.mark.parametrize('state', ['REFUSED', 'APPLIED', 'UNKNOWN'])
@pytest.mark.parametrize('helper', [False, True])
def test_actual_worker_serialization(helper_action, monkeypatch, state, helper):
    a = helper_action
    value = a.engine.make_receipt(a.value, state, 'TEST-ONLY', NOW) if helper else life.receipt(a.value, state, 'TEST-ONLY', NOW)
    output = []
    monkeypatch.setattr(h, 'ProtectedDeployment', Deployment)
    monkeypatch.setattr(h, 'worker', lambda *args, **kw: [value])
    monkeypatch.setattr(h, 'bounded_read', lambda *args: auth.encoded(dict(deadline=h.time.monotonic()+1, raw_hex=command(a).hex())))
    monkeypatch.setattr(h, 'bounded_write', lambda fd, data, budget: output.append(data))
    import resource
    monkeypatch.setattr(resource, 'setrlimit', lambda *args: None)
    assert h.main(['--worker']) == 0
    decoded = life.decode_receipt(h.strict_json(output[0])[0])
    assert decoded.model_dump(mode='json') == value.model_dump(mode='json')
    result = supervised(a, 'APPLY', output[0])
    assert result.state == 'COMPLETE' and result.lifecycle_receipts[0].receipt_id == value.receipt_id
    assert decoded.actual_kernel_application == 'UNVERIFIED' and decoded.system_change is False
    assert decoded.enforcement_state == 'NOT_EXECUTED'


@pytest.mark.parametrize('mode,owner,size', [
    (stat.S_IFREG | 0o640, 0, None), (stat.S_IFREG | 0o640, 1000, None),
    (stat.S_IFREG | 0o660, 0, None), (stat.S_IFIFO | 0o600, 0, None),
    (stat.S_IFDIR | 0o700, 0, None), (stat.S_IFLNK | 0o777, 0, None),
    (stat.S_IFREG | 0o600, 0, h.MAX_COMMAND+1)])
def test_enrollment_same_opened_inode(helper_action, monkeypatch, mode, owner, size):
    a = helper_action; raw = auth.encoded(a.config.enrollment); events = []; parts = [raw, b'']
    monkeypatch.setattr(h.ProtectedDeployment, 'check', lambda self: None)
    # Path validation sees a protected leaf; opening can see a replaced leaf.
    monkeypatch.setattr(nft, 'protected', lambda path, **kw: events.append(('protected', path)))
    def opened(path, flags):
        assert path == nft.REGISTRY and flags & os.O_NOFOLLOW and flags & os.O_NONBLOCK
        events.append(('open', 91)); return 91
    monkeypatch.setattr(os, 'open', opened)
    monkeypatch.setattr(os, 'fstat', lambda fd: (events.append(('stat', fd)) or SimpleNamespace(
        st_mode=mode, st_uid=owner, st_size=len(raw) if size is None else size)))
    monkeypatch.setattr(os, 'read', lambda fd, count: (events.append(('read', fd)) or parts.pop(0)))
    monkeypatch.setattr(os, 'close', lambda fd: events.append(('close', fd)))
    valid = mode == stat.S_IFREG | 0o640 and owner == 0 and size is None
    if valid:
        assert h.ProtectedDeployment().enrollment() == a.config.enrollment
        assert events.index(('stat', 91)) < events.index(('read', 91))
    else:
        with pytest.raises(ValueError): h.ProtectedDeployment().enrollment()
        assert not any(event[0] == 'read' for event in events)
    assert ('protected', nft.REGISTRY) in events and events[-1] == ('close', 91)


def test_enrollment_symlink_open_and_read_failures(helper_action, monkeypatch):
    monkeypatch.setattr(h.ProtectedDeployment, 'check', lambda self: None)
    monkeypatch.setattr(nft, 'protected', lambda *args, **kw: None)
    def nofollow(*args): raise OSError('TEST-ONLY nofollow symlink rejection')
    monkeypatch.setattr(os, 'open', nofollow)
    with pytest.raises(OSError): h.ProtectedDeployment().enrollment()
    monkeypatch.setattr(os, 'open', lambda *args: 91)
    monkeypatch.setattr(os, 'fstat', lambda fd: SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_size=2))
    def fail_read(*args): raise OSError('TEST-ONLY read error')
    monkeypatch.setattr(os, 'read', fail_read)
    closed = []; monkeypatch.setattr(os, 'close', closed.append)
    with pytest.raises(OSError): h.ProtectedDeployment().enrollment()
    assert closed == [91]


def test_configuration_enrollment_equality(helper_action, monkeypatch):
    a = helper_action
    monkeypatch.setattr(h.ProtectedDeployment, 'check', lambda self: None)
    monkeypatch.setattr(h, 'protected_read', lambda path: auth.encoded(a.config if path == h.CONFIGURATION else a.config.enrollment))
    assert h.ProtectedDeployment().configuration() == a.config
    other = a.config.enrollment.model_copy(update={'management_namespace_inode': 99})
    monkeypatch.setattr(h, 'protected_read', lambda path: auth.encoded(a.config if path == h.CONFIGURATION else other))
    with pytest.raises(ValueError, match='mismatch'): h.ProtectedDeployment().configuration()


class Pipe:
    def __init__(self, fd): self.fd = fd; self.closed = False
    def fileno(self): return self.fd
    def close(self): self.closed = True


class Child:
    pid = 424242
    def __init__(self, returncode=0):
        self.returncode = returncode; self.stdin = Pipe(40); self.stdout = Pipe(41); self.stderr = Pipe(42)
        self.waits = []
    def wait(self, timeout): self.waits.append(timeout); return self.returncode
    def poll(self): return self.returncode
    def kill(self): pytest.fail('direct PID kill is insufficient')


def process(monkeypatch, returncode=0, *, owned=True):
    now = [0.0]; child = Child(returncode)
    def popen(argv, **kw):
        assert kw['start_new_session'] and kw['close_fds']
        assert argv[1:4] == ['-I', '-S', '-B'] and 'shell' not in kw
        return child
    monkeypatch.setattr(subprocess, 'Popen', popen)
    monkeypatch.setattr(os, 'getpgid', lambda pid: child.pid if owned else child.pid+1)
    monkeypatch.setattr(os, 'getsid', lambda pid: child.pid)
    monkeypatch.setattr(h.time, 'sleep', lambda seconds: now.__setitem__(0, now[0]+seconds))
    return h.Process(b'{}', h.Budget(5, lambda: now[0])), now


@pytest.mark.parametrize('group', ['PRESENT', 'UNKNOWN', 'GONE', 'KILLED'])
def test_owned_group_cleanup_evidence(helper_action, monkeypatch, group):
    p, now = process(monkeypatch); signals = []; killed = [False]
    def send(pid, sig):
        assert pid == p.child.pid; signals.append(sig)
        if group == 'UNKNOWN': raise PermissionError('TEST-ONLY')
        if group == 'GONE' or group == 'KILLED' and killed[0]: raise ProcessLookupError()
        if sig == signal.SIGKILL: killed[0] = True
    monkeypatch.setattr(os, 'killpg', send)
    monkeypatch.setattr(os, 'set_blocking', lambda *args: None)
    monkeypatch.setattr(os, 'read', lambda *args: b'')
    value = helper_action.engine.make_receipt(helper_action.value, 'REFUSED', 'TEST-ONLY', NOW)
    p.receive = lambda *args: h.encode_worker_result([value])
    result = h.supervise(command(helper_action), p.budget, process_factory=lambda *args: p, deployment=Deployment())
    gone = group in ('GONE', 'KILLED')
    assert result.worker_stopped is gone and result.state == ('COMPLETE' if gone else 'OUTCOME_UNCERTAIN')
    assert result.process_evidence['group_status'] == ('GONE' if gone else group)
    assert result.process_evidence['direct_reaped'] is True
    assert now[0] <= 4 and all(wait <= 4 for wait in p.child.waits)
    assert all(sig in (0, signal.SIGKILL) for sig in signals)


def test_unverified_or_changed_group_never_signalled(monkeypatch):
    p, now = process(monkeypatch, owned=False)
    monkeypatch.setattr(os, 'killpg', lambda *args: pytest.fail('unowned group signalled'))
    monkeypatch.setattr(os, 'set_blocking', lambda *args: None)
    monkeypatch.setattr(os, 'read', lambda *args: b'')
    assert p.stop(1) is False and p.evidence()['group_status'] == 'UNKNOWN'
    p, now = process(monkeypatch)
    monkeypatch.setattr(os, 'getpgid', lambda pid: pid+1)
    assert p.stop(1) is False


def test_cleanup_never_restarts_deadline(monkeypatch):
    p, now = process(monkeypatch)
    monkeypatch.setattr(os, 'killpg', lambda *args: None)
    monkeypatch.setattr(os, 'set_blocking', lambda *args: None)
    monkeypatch.setattr(os, 'read', lambda *args: b'')
    assert p.stop(0.2) is False and now[0] <= 0.2
    first = p.cleanup_end
    assert p.stop(100) is False and p.cleanup_end == first and now[0] <= 0.2


@pytest.mark.parametrize('failure', ['timeout', 'malformed', 'nonzero', 'oversize', 'exception', 'success'])
def test_available_output_and_diagnostics(helper_action, monkeypatch, failure):
    a = helper_action; p, now = process(monkeypatch, 1 if failure == 'nonzero' else 0)
    value = a.engine.make_receipt(a.value, 'REFUSED', 'TEST-ONLY', NOW)
    out = h.encode_worker_result([value]) if failure == 'success' else b'PARTIAL_ACK\xff'
    err = b'DIAGNOSTIC\xfe'
    parts = {41: [out, b''], 42: [err, b'']}
    if failure == 'timeout': parts = {41: [out], 42: [err]}
    if failure == 'oversize': parts[41] = [out, b'x'*4096]*20 + [b'']
    class Selector:
        def __init__(self): self.items = {}
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def register(self, pipe, event): self.items[pipe] = SimpleNamespace(fileobj=pipe, events=event)
        def unregister(self, pipe): self.items.pop(pipe)
        def get_map(self): return self.items
        def select(self, wait):
            if failure == 'timeout' and not parts[41] and not parts[42]: now[0] = 3; return []
            now[0] += min(wait, .01)
            return [(key, key.events) for key in list(self.items.values())]
    monkeypatch.setattr(h.selectors, 'DefaultSelector', Selector)
    monkeypatch.setattr(os, 'set_blocking', lambda *args: None)
    monkeypatch.setattr(os, 'write', lambda fd, data: len(data))
    def read(fd, count):
        if failure == 'exception' and fd == 41 and not parts[41][0]: raise OSError('TEST-ONLY pipe error')
        return parts[fd].pop(0) if parts[fd] else b''
    monkeypatch.setattr(os, 'read', read)
    def gone(*args): raise ProcessLookupError()
    monkeypatch.setattr(os, 'killpg', gone)
    result = h.supervise(command(a), p.budget, process_factory=lambda *args: p, deployment=Deployment())
    evidence = result.process_evidence
    assert out.hex() in evidence['stdout_hex'] and err.hex() in evidence['stderr_hex']
    assert len(auth.encoded(result)) <= h.MAX_COMMAND
    if failure == 'success': assert result.state == 'COMPLETE' and result.lifecycle_receipts
    else: assert result.state == 'OUTCOME_UNCERTAIN' and not result.lifecycle_receipts
    if failure == 'oversize': assert evidence['stdout_truncated']


@pytest.mark.parametrize('operation', ['APPLY', 'INSPECT', 'REMOVE'])
@pytest.mark.parametrize('count', [0, 2])
def test_required_single_outcome(helper_action, operation, count):
    a = helper_action; value = a.engine.make_receipt(a.value, 'APPLIED', 'TEST-ONLY', NOW)
    assert supervised(a, operation, h.encode_worker_result([value]*count)).state == 'OUTCOME_UNCERTAIN'


@pytest.mark.parametrize('operation,state', [('INSPECT', 'APPLIED'), ('INSPECT', 'RESTORED'), ('INSPECT', 'RESERVED'),
    ('REMOVE', 'APPLIED'), ('REMOVE', 'RECOVERED_ACTIVE'), ('APPLY', 'RESERVED')])
def test_incompatible_operation_outcome(helper_action, operation, state):
    a = helper_action; value = a.engine.make_receipt(a.value, state, 'TEST-ONLY', NOW)
    assert supervised(a, operation, h.encode_worker_result([value])).state == 'OUTCOME_UNCERTAIN'


@pytest.mark.parametrize('field', ['schema_version', 'receipt_id', 'use_key', 'input_sha256', 'authorization_id', 'proposal_id'])
def test_outcome_identity_and_input_rejection(helper_action, field):
    a = helper_action; value = a.engine.make_receipt(a.value, 'APPLIED', 'TEST-ONLY', NOW).model_dump(mode='json')
    value[field] = 'other'
    # A correctly rehashed mismatched input still must be rejected.
    if field not in ('schema_version', 'receipt_id'):
        value['receipt_id'] = h.identity('lab_tcp_helper_receipt', {k:v for k,v in value.items() if k != 'receipt_id'})
    assert supervised(a, 'APPLY', auth.encoded([value])).state == 'OUTCOME_UNCERTAIN'


def test_verified_disable_empty_and_active(helper_action):
    a = helper_action
    assert supervised(a, 'DISABLE', b'[]').state == 'OUTCOME_UNCERTAIN'
    disabled = h.dispatch(h.parse_command(command(a, 'DISABLE')), a.engine)
    result = supervised(a, 'DISABLE', h.encode_worker_result(disabled))
    assert result.state == 'COMPLETE' and result.disable_acknowledgement.disabled is True and not result.lifecycle_receipts
    assert a.engine.apply(a.value).state == 'REFUSED' and not a.backend.calls
    with a.journal.locked() as db: assert db.execute('SELECT disabled FROM metadata').fetchone()[0] == 1
    tampered = json.loads(h.encode_worker_result(disabled)); tampered['disable_acknowledgement']['receipt_ids'] = ['other']
    assert supervised(a, 'DISABLE', auth.encoded(tampered)).state == 'OUTCOME_UNCERTAIN'


def test_recovery_positive_and_missing_reservation(helper_action):
    a = helper_action
    missing = h.dispatch(h.parse_command(command(a, 'INSPECT')), a.engine)
    assert supervised(a, 'INSPECT', h.encode_worker_result(missing)).state == 'COMPLETE'
    assert not a.backend.calls and missing[0].state == 'UNKNOWN'
    applied = a.engine.apply(a.value)
    inspected = h.dispatch(h.parse_command(command(a, 'INSPECT')), a.engine)
    assert inspected[0].state == 'RECOVERED_ACTIVE'
    assert supervised(a, 'INSPECT', h.encode_worker_result(inspected)).state == 'COMPLETE'
    removed = h.dispatch(h.parse_command(command(a, 'REMOVE')), a.engine)
    assert removed[0].state == 'RESTORED'
    assert supervised(a, 'REMOVE', h.encode_worker_result(removed)).state == 'COMPLETE'
    # APPLY redelivery may truthfully return the persisted recovery/no-op result.
    assert supervised(a, 'APPLY', h.encode_worker_result([a.engine.apply(a.value)])).state == 'COMPLETE'
    assert len(a.backend.calls) == 2 and applied.actual_kernel_application == 'UNVERIFIED'


@pytest.mark.parametrize('failure', ['REJECTED', 'UNCERTAIN', 'INCOMPATIBLE', 'untyped', 'after_return'])
def test_typed_native_failure_consumption(helper_action, monkeypatch, failure):
    a = helper_action; attempts = []; mutations = []
    class Composition(h.HelperEngine):
        def validate_backend(self, backend): assert backend is a.backend  # Fake deployment boundary only.
    a.backend.mode = 'LIBNFTABLES_1_1_3'
    engine = Composition(a.journal, lambda: a.config, a.backend, a.bundle.store, clock=a.clock)
    def insert(request):
        attempts.append(request)
        if failure != 'REJECTED': mutations.append(request)
        if failure == 'after_return': return
        if failure == 'untyped': raise ValueError('DEFINITELY_REJECTED_BEFORE_APPLICATION')
        raise nft.AdapterError(getattr(nft.State, failure), 'identical TEST-ONLY diagnostics')
    monkeypatch.setattr(a.backend, 'insert', insert)
    if failure == 'after_return':
        def after(name):
            if name == 'after_application': raise nft.AdapterError(nft.State.REJECTED, 'TEST-ONLY after mutation')
        engine.checkpoint = after
    result = engine.apply(a.value); definite = failure == 'REJECTED'
    assert result.state == ('REFUSED' if definite else 'UNKNOWN')
    assert result.actual_kernel_application == ('NOT_ATTEMPTED' if definite else 'UNCERTAIN')
    assert result.enforcement_state == ('NOT_EXECUTED' if definite else 'UNCERTAIN')
    assert result.system_change is (False if definite else None)
    assert len(mutations) == (0 if definite else 1)
    assert engine.apply(a.value) == result and len(attempts) == 1
    updated = a.value.signed.model_copy(update={'issued_at': NOW+lab.timedelta(seconds=1)})
    fresh = lab.envelope(a.request, updated, a.bundle.key.sign(lab.signing_bytes(updated)).hex())
    a.clock.advance(1)
    assert engine.apply(fresh).state == 'REFUSED' and len(attempts) == 1
    assert result.independent_connection_effect == 'NOT_TESTED'


def test_historical_engine_does_not_change_typed_error_semantics(action, monkeypatch):
    def insert(request): raise nft.AdapterError(nft.State.REJECTED, 'TEST-ONLY')
    monkeypatch.setattr(action.backend, 'insert', insert)
    assert action.engine.apply(action.value).state == 'UNKNOWN'


def test_reservation_before_single_insert_and_replay(helper_action):
    a = helper_action; checked = []
    def confirm():
        # Insertion occurs with the journal lock held; inspect committed state read-only.
        import sqlite3
        with sqlite3.connect(a.journal.root/'journal.sqlite') as db:
            record = a.journal.get(db, lab.key_for(a.value))
            assert record['state'] == 'RESERVED' and a.journal.result(db, record).state == 'RESERVED'
            checked.append(record['sequence'])
    a.backend.commit_hook = confirm
    applied = a.engine.apply(a.value)
    assert applied.state == 'APPLIED' and checked == [1]
    count = len(a.backend.calls)
    replay = a.engine.replay_receipt(applied, a.value, a.config, NOW)
    assert replay['backend_invoked'] is False and replay['currently_executable'] is False
    assert len(a.backend.calls) == count


@pytest.mark.parametrize('test_name', ['test_duplicate_concurrent_no_refresh_and_conflict',
    'test_lost_ack_and_late_completion_unknown', 'test_remove_only_after_expired_approval_and_unrelated_state',
    'test_disable_race_and_restart_latch', 'test_disable_wins_race_no_apply', 'test_denial_expiration_and_no_backend'])
def test_retained_invariants_on_helper(helper_action, test_name):
    getattr(existing, test_name)(helper_action)


@pytest.mark.parametrize('phase', ['after_reservation', 'before_application'])
def test_helper_expiry_between_checks(helper_action, phase):
    existing.test_expiry_between_checks(helper_action, phase)


@pytest.mark.parametrize('scope', ['review', 'simulation'])
def test_helper_insufficient_scope(helper_action, scope):
    existing.test_current_legacy_scopes_insufficient(helper_action, scope)


@pytest.mark.parametrize('payload', [b'', b'{', b'[]', b'null'])
def test_structured_early_refusal(payload):
    result = h.supervise(payload, h.Budget(5, lambda: 0), process_factory=lambda *args: pytest.fail('worker launched'))
    assert result.state == 'REFUSED_BEFORE_WORKER' and result.operation is None
    assert result.reservation_status == 'NOT_CHECKED' and result.lifecycle_receipts == ()


def test_early_deployment_and_elapsed_validation_fail_closed(helper_action):
    a = helper_action; now = [0]
    class Slow:
        def check(self): now[0] = 6
    result = h.supervise(command(a), h.Budget(5, lambda: now[0]), deployment=Slow(),
                         process_factory=lambda *args: pytest.fail('expired worker launched'))
    assert result.state == 'REFUSED_BEFORE_WORKER'
    assert not a.backend.calls and now[0] == 6  # Check cannot interrupt arbitrary validation.
    class Failed:
        def check(self): raise ValueError('TEST-ONLY deployment refused')
    assert h.supervise(command(a), h.Budget(5, lambda: 0), deployment=Failed()).state == 'REFUSED_BEFORE_WORKER'


def test_source_tree_deployment_still_refuses():
    with pytest.raises(ValueError, match='DEPLOYMENT_UNAVAILABLE'): h.ProtectedDeployment().check()


@pytest.mark.parametrize('state', ['REFUSED', 'APPLIED', 'UNKNOWN'])
@pytest.mark.parametrize('helper', [False, True])
def test_serialization_without_action_fixture(state, helper):
    # Exercise actual models/canonical serialization independently of missing snapshot fixtures.
    engine = object.__new__(h.HelperEngine)
    engine.backend = SimpleNamespace(mode='TEST_DOUBLE')
    value = engine.make_receipt(None, state, 'TEST-ONLY', NOW) if helper else life.receipt(None, state, 'TEST-ONLY', NOW)
    restored = life.decode_receipt(h.strict_json(h.encode_worker_result([value]))[0])
    assert restored.model_dump(mode='json') == value.model_dump(mode='json')
    assert restored.actual_kernel_application == 'UNVERIFIED' and restored.system_change is False


@pytest.mark.parametrize('change', ['application', 'removal', 'fake_effect'])
def test_contradictory_helper_facts_rejected(change):
    engine = object.__new__(h.HelperEngine)
    engine.backend = SimpleNamespace(mode='TEST_DOUBLE' if change == 'fake_effect' else 'LIBNFTABLES_1_1_3')
    value = engine.make_receipt(None, 'APPLIED', 'TEST-ONLY', NOW).model_dump(mode='json')
    if change == 'application':
        value.update(actual_kernel_application='NOT_ATTEMPTED', enforcement_state='NOT_EXECUTED', system_change=False)
    elif change == 'removal': value['removal_state'] = 'OWNED_ELEMENT_ABSENT'
    else: value['system_change'] = True
    with pytest.raises(ValueError): h.HelperReceipt.model_validate(value)
