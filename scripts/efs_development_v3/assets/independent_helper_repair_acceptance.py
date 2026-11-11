"""Frozen D1-D6 behavior checks. Not imported or executed during preparation.
Only test doubles cross process, namespace, privilege and native-library boundaries.
"""
import base64,json,os,stat
from types import SimpleNamespace
import pytest
from evidence_first_soc.policy import lab_tcp_helper as h,lab_tcp as lab,lab_tcp_nftables as nft,authorization as auth
from evidence_first_soc.policy import lab_tcp_lifecycle as life
from test_lab_tcp import action,bundle,sign,NOW,effects_forbidden

class Deployment:
    def check(self):pass
def command(a,operation='APPLY'):
    body=dict(schema_version='lab-tcp-helper-command/1',operation=operation)
    if operation=='APPLY':body['envelope']=a.value.model_dump(mode='json')
    elif operation!='DISABLE':body['use_key']=lab.key_for(a.value)
    return auth.encoded(body)
def reply(a,operation,values):
    class P:
        def __init__(self,*args):pass
        def receive(self,*args):return auth.encoded(values)
        def stop(self,*args):return True
    return h.supervise(command(a,operation),h.Budget(5,lambda:0),process_factory=P,deployment=Deployment())

@pytest.mark.parametrize('state',['REFUSED','APPLIED','UNKNOWN'])
@pytest.mark.parametrize('helper_type',[False,True])
def test_D1_real_receipt_worker_roundtrip(action,monkeypatch,state,helper_type):
    a=action;engine=h.HelperEngine(a.journal,lambda:a.config,a.backend,a.bundle.store,clock=a.clock)
    value=engine.make_receipt(a.value,state,'TEST-ONLY',NOW) if helper_type else life.receipt(a.value,state,'TEST-ONLY',NOW)
    captured=[]
    monkeypatch.setattr(h,'ProtectedDeployment',Deployment)
    monkeypatch.setattr(h,'worker',lambda *args,**kw:[value])
    monkeypatch.setattr(h,'bounded_read',lambda *args:auth.encoded(dict(deadline=h.time.monotonic()+1,raw_hex=command(a).hex())))
    monkeypatch.setattr(h,'bounded_write',lambda fd,data,budget:captured.append(data))
    import resource
    monkeypatch.setattr(resource,'setrlimit',lambda *args:None)
    assert h.main(['--worker'])==0
    restored=life.decode_receipt(json.loads(captured[0])[0])
    assert restored.model_dump(mode='json')==value.model_dump(mode='json')

@pytest.mark.parametrize('mode,uid,valid',[(stat.S_IFREG|0o640,0,True),(stat.S_IFREG|0o640,1000,False),
    (stat.S_IFREG|0o666,0,False),(stat.S_IFIFO|0o600,0,False),(stat.S_IFDIR|0o700,0,False)])
def test_D2_opened_enrollment_protection(action,monkeypatch,mode,uid,valid):
    data=auth.encoded(action.config.enrollment);chunks=[data,b''];calls=[]
    monkeypatch.setattr(h.ProtectedDeployment,'check',lambda self:None)
    monkeypatch.setattr(nft,'protected',lambda path,**kw:calls.append(('protect',path)))
    def opened(path,flags,*args):
        assert path==nft.REGISTRY and flags&os.O_NOFOLLOW and flags&os.O_NONBLOCK
        calls.append(('open',91));return 91
    monkeypatch.setattr(os,'open',opened)
    monkeypatch.setattr(os,'fstat',lambda fd:(calls.append(('stat',fd)) or SimpleNamespace(st_mode=mode,st_uid=uid,st_gid=0,st_nlink=1,st_dev=7,st_ino=222,st_size=len(data))))
    monkeypatch.setattr(os,'read',lambda fd,count:(calls.append(('read',fd)) or chunks.pop(0)))
    monkeypatch.setattr(os,'close',lambda fd:calls.append(('close',fd)))
    if valid:
        assert h.ProtectedDeployment().enrollment()==action.config.enrollment
        assert ('protect',nft.REGISTRY) in calls and calls.index(('stat',91))<calls.index(('read',91))
    else:
        with pytest.raises((ValueError,nft.AdapterError,OSError)):h.ProtectedDeployment().enrollment()
        assert not any(c[0]=='read' for c in calls)
    assert ('stat',91) in calls and ('close',91) in calls

class Pipe:
    def __init__(self,fd):self.fd=fd
    def fileno(self):return self.fd
    def close(self):pass
class Child:
    pid=424242
    def __init__(self,returncode=0):
        self.returncode=returncode;self.stdin=Pipe(40);self.stdout=Pipe(41);self.stderr=Pipe(42)
    def poll(self):return self.returncode
    def wait(self,timeout):return self.returncode
    def kill(self):pytest.fail('direct-only kill is not owned-group cleanup')
def process(monkeypatch,returncode=0):
    clock=[0.0];child=Child(returncode)
    monkeypatch.setattr(h.subprocess,'Popen',lambda *args,**kw:child)
    monkeypatch.setattr(os,'getpgid',lambda pid:child.pid)
    monkeypatch.setattr(os,'getsid',lambda pid:child.pid)
    monkeypatch.setattr(h.time,'sleep',lambda seconds:clock.__setitem__(0,clock[0]+seconds))
    return h.Process(b'{}',h.Budget(5,lambda:clock[0])),clock

@pytest.mark.parametrize('group',['PRESENT','UNKNOWN'])
def test_D3_reaped_parent_does_not_prove_group_gone(action,monkeypatch,group):
    p,clock=process(monkeypatch);signals=[]
    def send(pid,sig):
        assert pid==p.child.pid;signals.append(int(sig))
        if group=='UNKNOWN':raise PermissionError('TEST-ONLY unknown')
    monkeypatch.setattr(os,'killpg',send)
    value=life.receipt(action.value,'REFUSED','TEST-ONLY',NOW)
    p.receive=lambda *args:auth.encoded([value.model_dump(mode='json')])
    result=h.supervise(command(action),p.budget,process_factory=lambda *args:p,deployment=Deployment())
    assert result.state=='OUTCOME_UNCERTAIN' and result.worker_stopped is False
    assert clock[0]<=5 and signals
    evidence=json.dumps(result.model_dump(mode='json')).upper()
    assert group in evidence and ('REAP' in evidence or 'RETURNCODE' in evidence)

@pytest.mark.parametrize('failure',['timeout','malformed','nonzero'])
def test_D4_actual_receive_preserves_partial_evidence(action,monkeypatch,failure):
    p,clock=process(monkeypatch,1 if failure=='nonzero' else 0)
    out=b'PARTIAL_ACK_MARKER';err=b'HELPER_DIAGNOSTIC_MARKER'
    chunks={41:[out],42:[err]}
    if failure!='timeout':chunks={41:[out,b''],42:[err,b'']}
    class Selector:
        def __init__(self):self.items={}
        def __enter__(self):return self
        def __exit__(self,*args):pass
        def register(self,pipe,event,data=None):self.items[pipe]=SimpleNamespace(fileobj=pipe,data=data,fd=pipe.fileno(),events=event)
        def unregister(self,pipe):self.items.pop(pipe)
        def get_map(self):return self.items
        def select(self,wait):
            if failure=='timeout' and not chunks[41] and not chunks[42]:clock[0]=4;return []
            clock[0]+=min(wait,0.01)
            return [(key,key.events) for key in list(self.items.values())]
    monkeypatch.setattr(h.selectors,'DefaultSelector',Selector)
    monkeypatch.setattr(os,'set_blocking',lambda *args:None)
    monkeypatch.setattr(os,'write',lambda fd,data:len(data))
    monkeypatch.setattr(os,'read',lambda fd,count:chunks[fd].pop(0) if chunks[fd] else b'')
    monkeypatch.setattr(os,'killpg',lambda *args:(_ for _ in ()).throw(ProcessLookupError()))
    result=h.supervise(command(action),p.budget,process_factory=lambda *args:p,deployment=Deployment())
    assert result.state=='OUTCOME_UNCERTAIN' and not result.lifecycle_receipts
    text=json.dumps(result.model_dump(mode='json'))
    for data in [out,err]:
        assert any(token in text for token in [data.decode(),data.hex(),base64.b64encode(data).decode()])
    assert len(auth.encoded(result))<=h.MAX_COMMAND

@pytest.mark.parametrize('operation',['APPLY','INSPECT','REMOVE'])
@pytest.mark.parametrize('count',[0,2])
def test_D5_required_receipt_cardinality(action,operation,count):
    value=life.receipt(action.value,'APPLIED','TEST-ONLY',NOW).model_dump(mode='json')
    assert reply(action,operation,[value]*count).state=='OUTCOME_UNCERTAIN'
@pytest.mark.parametrize('state',['RESERVED','APPLIED','RESTORED'])
def test_D5_wrong_inspect_transition(action,state):
    value=life.receipt(action.value,state,'TEST-ONLY',NOW).model_dump(mode='json')
    assert reply(action,'INSPECT',[value]).state=='OUTCOME_UNCERTAIN'
def test_D5_valid_bound_refusal(action):
    value=life.receipt(action.value,'REFUSED','TEST-ONLY',NOW).model_dump(mode='json')
    result=reply(action,'APPLY',[value]);assert result.state=='COMPLETE' and result.lifecycle_receipts[0].receipt_id==value['receipt_id']
def test_D5_empty_disable_needs_latch_acknowledgement(action):
    assert reply(action,'DISABLE',[]).state!='COMPLETE','generic [] cannot assert a durable disable latch'

@pytest.mark.parametrize('adapter_state',[nft.State.REJECTED,nft.State.UNCERTAIN])
def test_D6_typed_failure_consumption(action,monkeypatch,adapter_state):
    a=action;attempts=[]
    def insert(request):
        attempts.append(request)
        raise nft.AdapterError(adapter_state,'identical diagnostic; use typed outcome')
    monkeypatch.setattr(a.backend,'insert',insert)
    class Composition(h.HelperEngine):
        def validate_backend(self,backend):assert backend is a.backend  # fake deployment boundary only
    a.backend.mode='LIBNFTABLES_1_1_3'
    engine=Composition(a.journal,lambda:a.config,a.backend,a.bundle.store,clock=a.clock)
    result=engine.apply(a.value)
    assert result.actual_kernel_application==('NOT_ATTEMPTED' if adapter_state==nft.State.REJECTED else 'UNCERTAIN')
    assert result.state==('REFUSED' if adapter_state==nft.State.REJECTED else 'UNKNOWN')
    assert result.independent_connection_effect=='NOT_TESTED' and len(attempts)==1
    assert engine.apply(a.value)==result and len(attempts)==1
    updated=a.value.signed.model_copy(update={'issued_at':NOW+lab.timedelta(seconds=1)})
    fresh=lab.envelope(a.request,updated,a.bundle.key.sign(lab.signing_bytes(updated)).hex())
    a.clock.advance(1);engine.apply(fresh);assert len(attempts)==1
