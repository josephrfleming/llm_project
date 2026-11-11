"""Actual adapter logic with fake libnftables/syscalls; never native kernel tests."""
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from types import SimpleNamespace
import ctypes
import json
import os
from pathlib import Path
from uuid import UUID

import pytest
from evidence_first_soc.policy import lab_tcp as lab, lab_tcp_nftables as nft
from evidence_first_soc.policy.lab_tcp_lifecycle import Engine
from test_lab_tcp import action, bundle, effects_forbidden, sign, NOW


@pytest.fixture(autouse=True)
def native_load_forbidden(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail('real native library/context reached')
    monkeypatch.setattr(ctypes, 'CDLL', forbidden)


class FakeDeployment:
    def __init__(self, enrollment): self.value = enrollment; self.fail = False
    def check(self):
        if self.fail: raise nft.AdapterError(nft.State.REJECTED, 'protected configuration rejected')
    def enrollment(self): self.check(); return self.value


class FakeNamespace:
    def __init__(self, enrollment, events):
        self.value = enrollment; self.events = events; self.fail = None; self.entered = False
    @contextmanager
    def enter(self, enrollment):
        self.events.append('resolve')
        if self.fail: raise nft.AdapterError(nft.State.REJECTED, self.fail)
        assert enrollment == self.value
        self.entered = True; self.events.append('enter')
        yield self.value.namespace
        self.events.append('close-pinned-fd'); self.entered = False
    def confirm(self, enrollment):
        assert self.entered and enrollment == self.value
        self.events.append('confirm')
    def state(self, enrollment):
        self.confirm(enrollment)
        return dict(loopback_only=True, no_routes=True, target_listener=True, control_listener=True, no_ipv6_target_listener=True)


def table(owner=None, expires=10):
    value = {'nftables': [
        {'metainfo': {'version': '1.1.3', 'release_name': 'TEST-ONLY', 'json_schema_version': 1}},
        {'table': {'family': 'ip', 'name': 'efs_lab_tcp_v1', 'handle': 1}},
        {'chain': {'family': 'ip', 'table': 'efs_lab_tcp_v1', 'name': 'output', 'type': 'filter', 'hook': 'output', 'prio': 0, 'policy': 'accept', 'handle': 2}},
        {'set': {'family': 'ip', 'table': 'efs_lab_tcp_v1', 'name': 'blocked_endpoint', 'type': ['ipv4_addr', 'inet_service'], 'flags': ['timeout'], 'handle': 3}},
        {'rule': {'family': 'ip', 'table': 'efs_lab_tcp_v1', 'chain': 'output', 'expr': json.loads(json.dumps(nft.RULE)), 'handle': 4}},
    ]}
    if owner:
        value['nftables'][3]['set']['elem'] = [{'elem': {'val': {'concat': ['127.0.0.1', 18080]}, 'timeout': 10, 'expires': expires, 'comment': owner}}]
    return value


class FakeLibrary:
    def __init__(self, a, events):
        self.a = a; self.events = events; self.calls = []; self.owner = None; self.expires = None
        self.error = None; self.query_hook = lambda: None; self.query_result = None
        self.unrelated = {'unrelated-table': 'unchanged'}
    def run(self, raw, *, before_command=None):
        if before_command is not None: before_command()
        self.events.append('library-run'); value = json.loads(raw)
        self.calls.append(value); operation, content = next(iter(value['nftables'][1].items()))
        if self.expires is not None and self.a.clock.monotonic() >= self.expires:
            self.owner = self.expires = None
        if operation == 'list':
            self.query_hook()
            return self.query_result or nft.Reply(0, json.dumps(table(self.owner, int(max(0, self.expires-self.a.clock.monotonic())) if self.owner else 10)).encode())
        if operation == 'create':
            if self.owner: return nft.Reply(-1, b'', b'File exists')
            element = content['element']['elem'][0]['elem']
            assert element['timeout'] == 10
            self.owner = element['comment']; self.expires = self.a.clock.monotonic() + 10
            if self.error == 'lost': raise TimeoutError('acknowledgement lost after insertion')
            if self.error == 'negative': return nft.Reply(-1, b'', b'permission denied')
            return nft.Reply(0, b'')
        if operation == 'delete':
            assert content['element']['elem'] == [{'concat': ['127.0.0.1', 18080]}]
            self.owner = self.expires = None
            return nft.Reply(0, b'')
        pytest.fail('unexpected adapter operation')


@pytest.fixture
def adapter(action):
    a = action; events = []; deployment = FakeDeployment(a.config.enrollment)
    ns = FakeNamespace(a.config.enrollment, events); library = FakeLibrary(a, events)
    def factory():
        assert ns.entered and events[-1] == 'confirm'
        events.append('construct-library'); return library
    # TEST-ONLY bridge to existing offline Engine guard. Production adapter never
    # claims TEST_DOUBLE, and the production guard/receipt model remain unchanged.
    class OfflineAdapter(nft.LibnftablesBackend): mode = 'TEST_DOUBLE'
    permission=nft.CurrentPermission(a.value,lambda:a.current[0],a.bundle.store,a.clock)
    backend = OfflineAdapter(deployment=deployment, namespace=ns, library_factory=factory, clock=a.clock,permission=permission)
    engine = Engine(a.journal, lambda: a.current[0], backend, a.bundle.store, clock=a.clock)
    return SimpleNamespace(a=a, events=events, deployment=deployment, ns=ns, library=library, backend=backend, engine=engine)


def mutations(a): return [x['nftables'][1] for x in a.library.calls if 'list' not in x['nftables'][1]]


def test_exact_json_and_normal_lifecycle(adapter):
    x=adapter; result=x.engine.apply(x.a.value)
    assert result.state == 'APPLIED' and result.actual_kernel_application == 'UNVERIFIED'
    assert result.system_change is False
    create=mutations(x)[0]['create']['element']
    assert create == {'family':'ip','table':'efs_lab_tcp_v1','name':'blocked_endpoint', 'elem':[{'elem':{'val':{'concat':['127.0.0.1',18080]},'timeout':10,'comment':lab.key_for(x.a.value)}}]}
    assert x.events.index('enter') < x.events.index('construct-library') < x.events.index('library-run')
    assert x.events[-1] == 'close-pinned-fd'
    assert x.engine.recover(result.use_key, remove=True).state == 'RESTORED'
    assert len(mutations(x)) == 2 and 'delete' in mutations(x)[1]
    assert x.library.unrelated == {'unrelated-table':'unchanged'}


@pytest.mark.parametrize('operation', ['add','replace','update','flush','QUERY_WITH_INPUT','execute'])
def test_unknown_operation(operation):
    with pytest.raises(nft.AdapterError): nft.document(operation)


@pytest.mark.parametrize('change', [{'port':18081},{'address':'::1'},{'timeout_seconds':10000},{'rule_text':'drop'},{'operation':'UPDATE'}])
def test_closed_request_fields(adapter,change):
    request=lab.request_for(adapter.a.value,adapter.a.config.enrollment,'INSERT_ONCE').model_dump(mode='json')
    request.update(change)
    with pytest.raises(ValueError): nft.document('INSERT_ONCE',request)
    assert not adapter.library.calls


def test_query_and_remove_do_not_contain_timeout(adapter):
    x=adapter
    assert json.loads(nft.document('QUERY'))['nftables'][1] == {'list':{'table':{'family':'ip','name':'efs_lab_tcp_v1'}}}
    raw=nft.document('REMOVE_ONLY',lab.request_for(x.a.value,x.a.config.enrollment,'REMOVE_ONLY'))
    assert b'timeout' not in raw and b'create' not in raw and b'comment' not in raw
    with pytest.raises(nft.AdapterError): nft.document('QUERY',{})


@pytest.mark.parametrize('reason', ['wrong boot','replaced namespace','management namespace','entry failed'])
def test_namespace_failure_before_transport(adapter,reason):
    adapter.ns.fail=reason
    assert adapter.engine.apply(adapter.a.value).state == 'UNKNOWN'
    assert 'construct-library' not in adapter.events and not mutations(adapter)


@pytest.mark.parametrize('failure', ['denied','expired','signature','policy'])
def test_auth_failure_no_namespace_or_transport(adapter,failure):
    x=adapter; value=x.a.value
    if failure=='denied': value=sign(x.a.bundle,x.a.request,'DENY')
    if failure=='expired': x.a.clock.advance(100)
    if failure=='signature': value=value.model_copy(update={'signature_hex':'00'*64})
    if failure=='policy': x.a.current[0]=x.a.config.model_copy(update={'executor':x.a.config.executor.model_copy(update={'version':'2'})})
    assert x.engine.apply(value).state == 'REFUSED'
    assert not x.events


@pytest.mark.parametrize('fault', ['extra-rule','missing-set','ipv6','refresh','version','timeout','unknown-field','malformed','oversized','duplicate-key','error'])
def test_incompatible_layout_response(adapter,fault):
    x=adapter; body=table()
    if fault=='extra-rule': body['nftables'].append(body['nftables'][-1])
    if fault=='missing-set': body['nftables'].pop(3)
    if fault=='ipv6': body['nftables'][1]['table']['family']='ip6'
    if fault=='refresh': body['nftables'][-1]['rule']['expr']=[{'update':{'set':'blocked_endpoint'}}]
    if fault=='version': body['nftables'][0]['metainfo']['version']='1.0.0'
    if fault=='timeout': body['nftables'][3]['set']['timeout']=10000
    if fault=='unknown-field': body['nftables'][3]['set']['map']='verdict'
    raw=json.dumps(body).encode()
    if fault=='malformed': raw=b'{' 
    if fault=='oversized': raw=b' '*65537
    if fault=='duplicate-key': raw=b'{"nftables":[],"nftables":[]}'
    x.library.query_result=nft.Reply(-1 if fault=='error' else 0,raw,b'unsupported' if fault=='error' else b'')
    assert x.engine.apply(x.a.value).state == 'UNKNOWN'
    assert not mutations(x)


@pytest.mark.parametrize('error', ['lost','negative'])
def test_uncertain_no_retry(adapter,error):
    x=adapter; x.library.error=error
    result=x.engine.apply(x.a.value)
    assert result.state=='UNKNOWN' and len(mutations(x))==1
    assert x.engine.apply(x.a.value)==result and len(mutations(x))==1
    recovered=x.engine.recover(result.use_key)
    assert recovered.state=='RECOVERED_ACTIVE' and len(mutations(x))==1
    x.a.clock.advance(11)
    assert x.engine.recover(result.use_key).state=='NO_ACTIVE_BLOCK'
    assert len(mutations(x))==1


def test_concurrent_duplicate_disable_and_replay(adapter):
    x=adapter
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(x.engine.apply,[x.a.value,x.a.value]))
    assert results[0]==results[1] and len(mutations(x))==1
    count=len(x.library.calls)
    replay=x.engine.replay_receipt(results[0],x.a.value,x.a.config,NOW)
    assert replay['backend_invoked'] is False and len(x.library.calls)==count
    x.engine.emergency_disable()
    assert len(mutations(x))==2
    assert x.engine.apply(x.a.value).state=='RESTORED' and len(mutations(x))==2


def test_disabled_before_apply(adapter):
    x=adapter; x.engine.emergency_disable()
    assert x.engine.apply(x.a.value).reason=='EMERGENCY_DISABLED'
    assert not x.events


def test_expiry_during_adapter_query_before_create(adapter):
    x=adapter
    with x.backend.pinned_session(x.a.config.enrollment) as session:
        x.library.query_hook=lambda:x.a.clock.advance(86)
        with pytest.raises(nft.AdapterError) as exc:
            session.insert(lab.request_for(x.a.value,x.a.config.enrollment,'INSERT_ONCE'))
        assert exc.value.outcome.state==nft.State.REJECTED
    assert not mutations(x)


def test_conflict_and_foreign_owner_removal(adapter):
    x=adapter; x.library.owner='lab_tcp_use_'+'ab'*32; x.library.expires=x.a.clock.monotonic()+10
    with x.backend.pinned_session(x.a.config.enrollment) as session:
        with pytest.raises(nft.AdapterError): session.insert(lab.request_for(x.a.value,x.a.config.enrollment,'INSERT_ONCE'))
        with pytest.raises(nft.AdapterError): session.remove(lab.request_for(x.a.value,x.a.config.enrollment,'REMOVE_ONLY'))
    assert not mutations(x)


def test_absent_removal_no_mutation(adapter):
    x=adapter
    with x.backend.pinned_session(x.a.config.enrollment) as session:
        session.remove(lab.request_for(x.a.value,x.a.config.enrollment,'REMOVE_ONLY'))
        assert session.last_outcome.state==nft.State.ABSENT
    assert not mutations(x)


def test_default_source_deployment_closed(action):
    backend=nft.LibnftablesBackend()
    with pytest.raises(ValueError,match='DEPLOYMENT_UNAVAILABLE'):
        Engine(action.journal,lambda:action.config,backend,action.bundle.store)
    with pytest.raises(nft.AdapterError,match='DEPLOYMENT_UNAVAILABLE'):
        with backend.pinned_session(action.config.enrollment): pytest.fail('native session opened')
    with pytest.raises(TypeError): bool(nft.Outcome(nft.State.ABSENT))


class Function:
    def __init__(self,fn): self.fn=fn
    def __call__(self,*args): return self.fn(*args)


@pytest.mark.parametrize('returncode',[0,-1])
def test_actual_c_binding_with_fake_abi(adapter,returncode):
    x=adapter; events=[]; output=ctypes.create_string_buffer(json.dumps(table()).encode()); error=ctypes.create_string_buffer(b'')
    fake=SimpleNamespace()
    values={'nft_ctx_new':123,'nft_ctx_free':None,'nft_ctx_input_set_flags':0,'nft_ctx_output_set_flags':None,
            'nft_ctx_clear_include_paths':None,'nft_ctx_clear_vars':None,'nft_ctx_buffer_output':0,'nft_ctx_buffer_error':0,
            'nft_ctx_get_output_buffer':ctypes.addressof(output),'nft_ctx_get_error_buffer':ctypes.addressof(error),'nft_run_cmd_from_buffer':returncode}
    for name,result in values.items():
        def call(*args,_name=name,_result=result): events.append((_name,args)); return _result
        setattr(fake,name,Function(call))
    native=nft.CtypesLibrary(x.deployment,loader=lambda path:fake)
    reply=native.run(nft.document('QUERY'))
    assert reply.returncode==returncode
    assert nft.parse_table(reply.output)==(None,None)
    assert ('nft_ctx_input_set_flags',(123,3)) in events
    assert ('nft_ctx_output_set_flags',(123,1936)) in events
    assert events[-1]==('nft_ctx_free',(123,))
    assert fake.nft_run_cmd_from_buffer.argtypes==[ctypes.c_void_p,ctypes.c_char_p]
    assert fake.nft_ctx_get_output_buffer.restype==ctypes.c_void_p


def test_bounded_native_buffer():
    value=ctypes.create_string_buffer(b'abcdef')
    with pytest.raises(nft.AdapterError): nft.CtypesLibrary.buffer(ctypes.addressof(value),3)
    assert nft.CtypesLibrary.buffer(ctypes.addressof(value),6)==b'abcdef'


def test_namespace_linux_syscall_order(adapter,monkeypatch):
    x=adapter; events=[]; enrollment=x.a.config.enrollment
    class FakePath:
        def __init__(self,value): self.value=value
        def iterdir(self): return iter(['single-thread'])
        def read_text(self): return str(enrollment.namespace.boot)
    monkeypatch.setattr(nft,'Path',FakePath)
    monkeypatch.setattr(os,'open',lambda *args: 20 if args[0]==nft.NAMESPACE else 21)
    monkeypatch.setattr(os,'close',lambda fd:events.append(('close',fd)))
    monkeypatch.setattr(os,'fstat',lambda fd:SimpleNamespace(st_dev=7,st_ino=222 if fd==20 else 111))
    monkeypatch.setattr(os,'stat',lambda p:SimpleNamespace(st_dev=7,st_ino=222))
    monkeypatch.setattr(nft.fcntl,'ioctl',lambda fd,operation:nft.CLONE_NEWNET)
    monkeypatch.setattr(os,'setns',lambda fd,flag:events.append(('setns',fd,flag)))
    ns=nft.LinuxNamespace(x.deployment)
    with ns.enter(enrollment) as identity:
        assert identity==enrollment.namespace
        events.append('transport-would-start')
    assert events==[('setns',20,nft.CLONE_NEWNET),'transport-would-start',('close',21),('close',20)]


@pytest.mark.parametrize('fault',['wrong-boot','wrong-inode','management','wrong-type','multiple-threads','setns-failed','confirmation-failed'])
def test_linux_validation_blocks_transport(adapter,monkeypatch,fault):
    x=adapter; enrollment=x.a.config.enrollment; calls=[]
    class FakePath:
        def __init__(self,value): self.value=value
        def iterdir(self): return iter(['one','two'] if fault=='multiple-threads' else ['one'])
        def read_text(self): return str(UUID(int=3) if fault=='wrong-boot' else enrollment.namespace.boot)
    monkeypatch.setattr(nft,'Path',FakePath)
    monkeypatch.setattr(os,'open',lambda *args:20 if args[0]==nft.NAMESPACE else 21)
    monkeypatch.setattr(os,'close',lambda fd:None)
    inode=333 if fault=='wrong-inode' else 111 if fault=='management' else 222
    monkeypatch.setattr(os,'fstat',lambda fd:SimpleNamespace(st_dev=7,st_ino=inode if fd==20 else 111))
    monkeypatch.setattr(os,'stat',lambda p:SimpleNamespace(st_dev=7,st_ino=111 if fault=='confirmation-failed' else 222))
    monkeypatch.setattr(nft.fcntl,'ioctl',lambda fd,op:0 if fault=='wrong-type' else nft.CLONE_NEWNET)
    def setns(*args):
        calls.append('setns')
        if fault=='setns-failed':raise OSError('TEST-ONLY namespace syscall failed')
    monkeypatch.setattr(os,'setns',setns)
    backend=nft.LibnftablesBackend(deployment=x.deployment,namespace=nft.LinuxNamespace(x.deployment),library_factory=lambda:calls.append('TRANSPORT'))
    with pytest.raises((ValueError,OSError)):
        with backend.pinned_session(enrollment):pytest.fail('unexpected namespace success')
    assert 'TRANSPORT' not in calls


def test_changed_trusted_configuration_during_query(adapter):
    x=adapter
    with x.backend.pinned_session(x.a.config.enrollment) as session:
        def change(): x.a.current[0]=x.a.config.model_copy(update={'executor':x.a.config.executor.model_copy(update={'version':'CHANGED'})})
        x.library.query_hook=change
        with pytest.raises(nft.AdapterError) as exc:session.insert(lab.request_for(x.a.value,x.a.config.enrollment,'INSERT_ONCE'))
        assert exc.value.outcome.state==nft.State.REJECTED
    assert not mutations(x)


def test_closed_session_and_missing_verifier(adapter):
    x=adapter
    with x.backend.pinned_session(x.a.config.enrollment) as session:
        session.permission=None
        with pytest.raises(nft.AdapterError):session.insert(lab.request_for(x.a.value,x.a.config.enrollment,'INSERT_ONCE'))
    with pytest.raises(nft.AdapterError):session.inspect()
    assert not x.library.calls


@pytest.mark.parametrize('scope',['review','simulation'])
def test_fresh_legacy_scopes_no_adapter_transport(adapter,scope):
    from test_lab_tcp import test_current_legacy_scopes_insufficient as check_scope
    x=adapter; x.a.engine=x.engine
    check_scope(x.a,scope)
    assert not x.events


def test_normal_import_show_replay_do_not_initialize_native(adapter,capsys):
    from evidence_first_soc.cli import main
    x=adapter
    args=['--data-dir',str(x.a.bundle.store.root)]
    assert main(args+['response','show',x.a.proposal.response_decision_id])==0
    assert main(args+['response','explain',x.a.proposal.response_decision_id])==0
    assert lab.replay(x.a.value,x.a.config,x.a.bundle.store,NOW)['backend_invoked'] is False
    assert not x.events


@pytest.mark.parametrize('fault',['negative','exception','oversized','malformed'])
def test_mutation_explicit_uncertainty(adapter,fault):
    x=adapter
    original=x.library.run
    def bad(raw,*,before_command=None):
        if 'create' not in json.loads(raw)['nftables'][1]:return original(raw,before_command=before_command)
        if before_command:before_command()
        if fault=='exception':raise TimeoutError('TEST-ONLY no acknowledgement')
        if fault=='negative':return nft.Reply(-1,b'',b'File exists')
        if fault=='oversized':return nft.Reply(0,b'',b'x'*4097)
        return {'success':True}
    x.library.run=bad
    with x.backend.pinned_session(x.a.config.enrollment) as session:
        with pytest.raises(nft.AdapterError) as exc:session.insert(lab.request_for(x.a.value,x.a.config.enrollment,'INSERT_ONCE'))
        assert exc.value.outcome.state==nft.State.UNCERTAIN
        assert session.last_outcome.state==nft.State.UNCERTAIN


def test_readback_seconds_and_numeric_type_validation():
    owner='lab_tcp_use_'+'12'*32
    assert nft.parse_table(json.dumps(table(owner,9)).encode())==(owner,9.0)
    for field,value in [('expires',10000),('expires',True),('timeout',True),('timeout',10000),('comment','not-owned')]:
        body=table(owner);body['nftables'][3]['set']['elem'][0]['elem'][field]=value
        with pytest.raises(nft.AdapterError):nft.parse_table(json.dumps(body).encode())


def test_crash_after_mutation_uses_existing_reservation(adapter):
    x=adapter
    def crash(point):
        if point=='after_application':raise SystemExit('TEST-ONLY worker crash')
    x.engine.checkpoint=crash
    with pytest.raises(SystemExit):x.engine.apply(x.a.value)
    assert len(mutations(x))==1
    x.engine.checkpoint=lambda point:None
    assert x.engine.apply(x.a.value).state=='RESERVED'
    result=x.engine.recover(lab.key_for(x.a.value))
    assert result.state=='RECOVERED_ACTIVE' and len(mutations(x))==1
    x.ns.fail='namespace disappeared/replaced'
    assert x.engine.recover(result.use_key,remove=True).state=='UNKNOWN'
    assert len(mutations(x))==1


def test_concurrent_conflicting_requests(adapter):
    x=adapter
    request=lab.create_request(x.a.proposal,x.a.config,NOW,NOW+timedelta(seconds=100),NOW+timedelta(seconds=60),'55'*16)
    other=sign(x.a.bundle,request)
    # Distinct one-shot invocations bind distinct exact envelopes, while sharing
    # the protected enrollment journal/lock and the fake kernel state.
    second_backend=type(x.backend)(deployment=x.deployment,namespace=x.ns,
        library_factory=x.backend.library_factory,clock=x.a.clock,
        permission=nft.CurrentPermission(other,lambda:x.a.current[0],x.a.bundle.store,x.a.clock))
    second=Engine(x.a.journal,lambda:x.a.current[0],second_backend,x.a.bundle.store,clock=x.a.clock)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first=pool.submit(x.engine.apply,x.a.value)
        later=pool.submit(second.apply,other)
        results=[first.result(),later.result()]
    assert sorted(r.state for r in results)==['APPLIED','REFUSED']
    assert len(mutations(x))==1


def test_disable_race_serializes_with_apply(adapter):
    import threading
    x=adapter; reached=threading.Event(); release=threading.Event(); disable_started=threading.Event()
    def pause(point):
        if point=='before_application':
            reached.set(); assert release.wait(timeout=3)
    x.engine.checkpoint=pause
    def disable():
        disable_started.set(); return x.engine.emergency_disable()
    with ThreadPoolExecutor(max_workers=2) as pool:
        apply=pool.submit(x.engine.apply,x.a.value)
        assert reached.wait(timeout=3)
        remove=pool.submit(disable)
        assert disable_started.wait(timeout=3)
        release.set()
        assert apply.result(timeout=3).state=='APPLIED'
        assert remove.result(timeout=3)[0].state=='RESTORED'
    assert len(mutations(x))==2
    assert x.engine.apply(x.a.value).state=='RESTORED'


@pytest.mark.parametrize('fault',['callback','context','output-buffer','error-buffer'])
def test_native_precommand_refusal_frees_context_without_call(adapter,fault):
    events=[]; fake=SimpleNamespace()
    names=['nft_ctx_new','nft_ctx_free','nft_ctx_input_set_flags','nft_ctx_output_set_flags','nft_ctx_clear_include_paths','nft_ctx_clear_vars','nft_ctx_buffer_output','nft_ctx_buffer_error','nft_ctx_get_output_buffer','nft_ctx_get_error_buffer','nft_run_cmd_from_buffer']
    for name in names:
        def call(*args,_name=name):
            events.append(_name)
            if _name=='nft_ctx_new':return 0 if fault=='context' else 123
            if (_name=='nft_ctx_buffer_output' and fault=='output-buffer') or (_name=='nft_ctx_buffer_error' and fault=='error-buffer'):return -1
            return 0
        setattr(fake,name,Function(call))
    native=nft.CtypesLibrary(adapter.deployment,loader=lambda p:fake)
    def refuse():raise nft.AdapterError(nft.State.REJECTED,'TEST-ONLY final current permission failed')
    with pytest.raises(nft.AdapterError) as exc:native.run(nft.document('QUERY'),before_command=refuse)
    assert exc.value.outcome.state==nft.State.REJECTED
    assert 'nft_run_cmd_from_buffer' not in events
    assert ('nft_ctx_free' in events)==(fault!='context')


@pytest.mark.parametrize('counter',[{'packets':True,'bytes':0},{'packets':-1,'bytes':0},{'packets':0,'bytes':0,'extra':1}])
def test_closed_rule_counter_validation(counter):
    body=table();body['nftables'][-1]['rule']['expr'][3]={'counter':counter}
    with pytest.raises(nft.AdapterError):nft.parse_table(json.dumps(body).encode())


def test_owned_rule_counters_are_observations_not_authority():
    body=table();body['nftables'][-1]['rule']['expr'][3]={'counter':{'packets':12,'bytes':720}}
    assert nft.parse_table(json.dumps(body).encode(),with_counter=True)==(None,None,{'packets':12,'bytes':720})


@pytest.mark.parametrize('fault',['missing-library','missing-symbol'])
def test_native_feature_unavailable_without_fallback(adapter,fault):
    def loader(path):
        assert path==str(nft.LIBRARY)
        if fault=='missing-library':raise OSError('TEST-ONLY dependency missing')
        return SimpleNamespace()
    with pytest.raises(nft.AdapterError) as exc:nft.CtypesLibrary(adapter.deployment,loader=loader)
    assert exc.value.outcome.state==nft.State.INCOMPATIBLE
    assert not adapter.events
