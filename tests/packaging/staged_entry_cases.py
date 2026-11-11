"""Actual staged entry/Engine with TEST-ONLY trust, process and namespace boundaries."""
from contextlib import contextmanager
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest
import efs_staged_entry as entry
from evidence_first_soc.policy import lab_tcp_helper as h, lab_tcp as lab, authorization as auth
from evidence_first_soc.policy.lab_tcp_lifecycle import Journal
from evidence_first_soc.storage import Store


class Clock:
    def __init__(self,at):self.at=at;self.tick=1000.0
    def utc(self):return self.at
    def monotonic(self):return self.tick
    def advance(self,n):self.at+=timedelta(seconds=n);self.tick+=n


class FakeBackend:
    mode='TEST_DOUBLE'
    def __init__(self,enrollment,clock):
        self.enrollment=enrollment;self.clock=clock;self.owner=None;self.expires=None
        self.calls=[];self.opens=[];self.lost_ack=False;self.late=False
    @contextmanager
    def pinned_session(self,enrollment):
        assert enrollment==self.enrollment;self.opens.append(enrollment.namespace)
        yield SimpleNamespace(entered_namespace=enrollment.namespace,entry_verified=True,
                              inspect=self.inspect,insert=self.insert,remove=self.remove)
    def inspect(self):
        if self.expires is not None and self.clock.monotonic()>=self.expires:self.owner=None;self.expires=None
        return lab.Snapshot(namespace=self.enrollment.namespace,loopback_only=True,no_routes=True,
            target_listener=True,control_listener=True,no_ipv6_target_listener=True,template_sha256=lab.TEMPLATE_HASH,
            element_owner=self.owner,remaining_seconds=max(0,self.expires-self.clock.monotonic()) if self.owner else None)
    def insert(self,request):
        assert request.operation=='INSERT_ONCE' and request.timeout_seconds==10
        assert request.template.address=='127.0.0.1' and request.template.port==18080
        assert self.owner is None;self.calls.append(request);self.owner=request.owner_key;self.expires=self.clock.monotonic()+10
        if self.late:self.clock.advance(70)
        if self.lost_ack:raise TimeoutError('TEST-ONLY lost acknowledgement')
    def remove(self,request):
        assert request.operation=='REMOVE_ONLY' and request.timeout_seconds is None and request.owner_key==self.owner
        self.calls.append(request);self.owner=None;self.expires=None


@pytest.fixture
def ctx(request,tmp_path,monkeypatch):
    data=json.loads(request.config._efs_test_data.read_bytes())
    assert data['label']=='EPHEMERAL_TEST_ONLY_NOT_A_REAL_APPROVAL'
    config=lab.Configuration.model_validate(data['configuration']);clock=Clock(datetime.fromisoformat(data['now']))
    value=lab.Envelope.model_validate(data['envelope']);backend=FakeBackend(config.enrollment,clock)
    store=object.__new__(Store);store.root=Path(data['store'])
    journal=Journal.initialize(tmp_path/'journal');trusted=tmp_path/'trusted';trusted.mkdir(mode=0o700)
    policy=trusted/'configuration.json';policy.write_bytes(auth.encoded(config));policy.chmod(0o600)
    def configuration():
        s=policy.lstat()
        if policy.is_symlink() or s.st_uid!=os.getuid() or s.st_mode&0o077:
            raise ValueError('TEST-ONLY insecure trusted configuration')
        return lab.Configuration.model_validate(h.strict_json(policy.read_bytes()))
    engine=h.HelperEngine(journal,configuration,backend,store,clock=clock)
    class Deployment:
        def check(self):configuration()
    monkeypatch.setattr(h,'ProtectedDeployment',Deployment)
    def init(p,raw,budget):p.raw=raw;p.budget=budget
    def receive(p,timeout):
        if state.receive_timeout:raise TimeoutError('TEST-ONLY worker receive timeout')
        return h.encode_worker_result(h.dispatch(h.parse_command(p.raw),engine))
    monkeypatch.setattr(h.Process,'__init__',init)
    monkeypatch.setattr(h.Process,'receive',receive)
    monkeypatch.setattr(h.Process,'stop',lambda p,timeout:state.stopped)
    monkeypatch.setattr(h.Process,'evidence',lambda p:dict(owned_group_verified=True,
        group_status='GONE' if state.stopped else 'UNKNOWN',stdout_hex='54455354',stderr_hex=''))
    state=SimpleNamespace(data=data,config=config,value=value,backend=backend,clock=clock,store=store,
        journal=journal,engine=engine,policy=policy,receive_timeout=False,stopped=True)
    def call(operation='APPLY',envelope=None,raw=None):
        body=dict(schema_version='lab-tcp-helper-command/1',operation=operation)
        if operation=='APPLY':body['envelope']=(envelope or state.value).model_dump(mode='json')
        if operation in ('INSPECT','REMOVE'):body['use_key']=lab.key_for(state.value)
        command=auth.encoded(body) if raw is None else raw
        output=[]
        monkeypatch.setattr(h,'bounded_read',lambda *args:command)
        monkeypatch.setattr(h,'bounded_write',lambda fd,value,budget:output.append(value))
        search=list(sys.path)
        try:status=entry.main([])
        finally:sys.path[:]=search
        assert status==0 and len(output)==1
        return h.SupervisionReceipt.model_validate(h.strict_json(output[0]))
    state.call=call
    return state


def test_staged_import_identity():
    root=Path(entry.__file__).parent
    assert Path(h.__file__).is_relative_to(root/'python')
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    import pydantic,cryptography,duckdb
    assert all(Path(m.__file__).is_relative_to(root/'dependencies') for m in [pydantic,cryptography,duckdb])


@pytest.mark.parametrize('module',['application','dependency'])
def test_import_escape_rejected(monkeypatch,module):
    import pydantic
    monkeypatch.setattr(h if module=='application' else pydantic,'__file__','/tmp/caller-controlled.py')
    search=list(sys.path)
    try:
        with pytest.raises(ValueError,match='import escaped'):entry.load_helper()
    finally:sys.path[:]=search


@pytest.mark.parametrize('kind',['interpreter','dependency'])
def test_runtime_compatibility_mismatch_before_backend(ctx,kind):
    path=Path(entry.__file__).parent/'compatibility.json';raw=path.read_bytes();body=json.loads(raw)
    if kind=='interpreter':body['python']['version']='0.0.0'
    else:body['dependencies']['pydantic']['version']='0.0.0'
    search=list(sys.path)
    try:
        path.write_bytes(auth.encoded(body))
        assert entry.main([])==2 and not ctx.backend.calls and not ctx.backend.opens
    finally:path.write_bytes(raw);sys.path[:]=search


def test_entry_apply_duplicate_and_remove(ctx):
    a=ctx;first=a.call();assert first.state=='COMPLETE'
    assert first.lifecycle_receipts[0].state=='APPLIED'
    assert first.lifecycle_receipts[0].actual_kernel_application=='UNVERIFIED'
    assert first.lifecycle_receipts[0].system_change is False
    before=a.backend.expires
    assert a.call().lifecycle_receipts==first.lifecycle_receipts
    assert len(a.backend.calls)==1 and a.backend.expires==before
    assert a.call('INSPECT').lifecycle_receipts[0].state=='RECOVERED_ACTIVE'
    assert len(a.backend.calls)==1
    assert a.call('REMOVE').lifecycle_receipts[0].state=='RESTORED'
    assert [r.operation for r in a.backend.calls]==['INSERT_ONCE','REMOVE_ONLY']


def test_consumed_episode_new_signature(ctx):
    a=ctx;assert a.call().lifecycle_receipts[0].state=='APPLIED';a.call('REMOVE');a.clock.advance(1)
    renewed=lab.Envelope.model_validate(a.data['renewed'])
    result=a.call(envelope=renewed)
    assert result.lifecycle_receipts[0].state=='REFUSED' and len(a.backend.calls)==2


@pytest.mark.parametrize('failure',['lost_ack','late'])
def test_uncertain_episode_never_reinserted(ctx,failure):
    a=ctx;setattr(a.backend,failure,True);r=a.call();assert r.state=='COMPLETE'
    assert r.lifecycle_receipts[0].state=='UNKNOWN'
    assert a.call().lifecycle_receipts==r.lifecycle_receipts and len(a.backend.calls)==1
    a.call('REMOVE');assert all(r.operation=='REMOVE_ONLY' for r in a.backend.calls[1:])


@pytest.mark.parametrize('failure',['timeout','cleanup'])
def test_supervision_uncertainty(ctx,failure):
    a=ctx;a.receive_timeout=failure=='timeout';a.stopped=failure!='cleanup'
    result=a.call();assert result.state=='OUTCOME_UNCERTAIN'
    assert result.retry_application is False and result.reservation_status=='SEE_DURABLE_JOURNAL'
    assert result.worker_stopped is a.stopped


def test_remove_after_expiry_and_no_automatic_insert(ctx):
    a=ctx;a.call();a.clock.advance(101)
    result=a.call('REMOVE');assert result.lifecycle_receipts[0].state=='NO_ACTIVE_BLOCK'
    assert [r.operation for r in a.backend.calls]==['INSERT_ONCE']
    assert a.call().lifecycle_receipts[0].state=='NO_ACTIVE_BLOCK'
    assert len(a.backend.calls)==1


def test_emergency_disable_persistence(ctx):
    a=ctx;a.call();result=a.call('DISABLE')
    assert result.disable_acknowledgement.disabled is True
    assert result.lifecycle_receipts[0].state=='RESTORED'
    restarted=h.HelperEngine(Journal(a.journal.root),lambda:a.config,a.backend,a.store,clock=a.clock)
    with restarted.journal.locked() as db:assert db.execute('SELECT disabled FROM metadata').fetchone()[0]==1
    assert a.call().lifecycle_receipts[0].state=='RESTORED'
    result=a.call(envelope=lab.Envelope.model_validate(a.data['renewed']))
    assert result.lifecycle_receipts[0].state=='REFUSED' and len(a.backend.calls)==2


@pytest.mark.parametrize('raw',[b'',b'{',b'[]',b'null',b'{"schema_version":"lab-tcp-helper-command/1","operation":"EXEC"}',
    b'{"schema_version":"lab-tcp-helper-command/1","operation":"DISABLE","verified":true}',
    b'{"schema_version":"lab-tcp-helper-command/1","operation":"DISABLE","operation":"APPLY"}'])
def test_malformed_before_backend(ctx,raw):
    result=ctx.call(raw=raw);assert result.state=='REFUSED_BEFORE_WORKER' and not ctx.backend.calls and not ctx.backend.opens


@pytest.mark.parametrize('field,value',[('destination_port',18081),('duration_seconds',11),
    ('destination_address','192.0.2.1'),('action_type','SIMULATE_CONTAINMENT')])
def test_wrong_scope_before_backend(ctx,field,value):
    body=dict(schema_version='lab-tcp-helper-command/1',operation='APPLY',envelope=ctx.value.model_dump(mode='json'))
    body['envelope']['request']['proposal']['parameters'][field]=value
    assert ctx.call(raw=auth.encoded(body)).state=='REFUSED_BEFORE_WORKER'
    assert not ctx.backend.calls and not ctx.backend.opens


def test_denied_valid_signature_before_namespace(ctx):
    result=ctx.call(envelope=lab.Envelope.model_validate(ctx.data['denied']))
    assert result.lifecycle_receipts[0].state=='REFUSED' and not ctx.backend.opens and not ctx.backend.calls


@pytest.mark.parametrize('index',[0,1])
def test_review_simulation_insufficient(ctx,index):
    old=ctx.data['legacy'][index];raw=bytes.fromhex(old['policy_hex'])
    assert lab.verify_legacy_scope(Path(old['path']),raw,ctx.store,ctx.clock.utc()).state=='SCOPE_INSUFFICIENT'
    assert ctx.engine.reject_legacy_authorization(Path(old['path']),raw,ctx.clock.utc()).state=='REFUSED'
    body=dict(schema_version='lab-tcp-helper-command/1',operation='APPLY',envelope=json.loads(Path(old['path']).read_bytes()))
    assert ctx.call(raw=auth.encoded(body)).state=='REFUSED_BEFORE_WORKER'
    assert not ctx.backend.calls and not ctx.backend.opens


@pytest.mark.parametrize('failure',['missing','writable','symlink'])
def test_missing_insecure_configuration(ctx,failure):
    if failure=='missing':ctx.policy.unlink()
    if failure=='writable':ctx.policy.chmod(0o666)
    if failure=='symlink':
        alternate=ctx.policy.with_name('alternate');ctx.policy.rename(alternate);ctx.policy.symlink_to(alternate)
    search=list(sys.path)
    try:assert entry.main([])==2
    finally:sys.path[:]=search
    assert not ctx.backend.calls and not ctx.backend.opens


def test_caller_cannot_supply_configuration_or_backend(capsys):
    assert entry.main(['--configuration','/tmp/caller','--backend','native'])==2
    body=json.loads(capsys.readouterr().out)
    assert body['schema_version']=='lab-tcp-package-refusal/1' and body['system_change'] is False


def test_source_tree_real_backend_gate():
    from evidence_first_soc.policy import lab_tcp_nftables as nft
    with pytest.raises((ValueError,nft.AdapterError)):nft.Deployment().check()
    with pytest.raises(ValueError,match='DEPLOYMENT_UNAVAILABLE'):h.ProtectedDeployment().check()


def test_current_configuration_not_caller_claim(ctx):
    config=ctx.config.model_copy(update={'trust':ctx.config.trust.model_copy(update={'version':'different-active-version'})})
    ctx.policy.write_bytes(auth.encoded(config))
    result=ctx.call()
    assert result.lifecycle_receipts[0].verification.state=='INVALID' and not ctx.backend.opens


def test_forged_signature_before_backend(ctx):
    value=ctx.value.model_copy(update={'signature_hex':'00'*64})
    result=ctx.call(envelope=value)
    assert result.lifecycle_receipts[0].state=='REFUSED' and not ctx.backend.opens


# Exact existing process-boundary tests, reused against the staged helper.
import subprocess
import signal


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
