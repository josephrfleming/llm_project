"""Offline action lifecycle: ephemeral keys, SQLite temp files and fake namespace/kernel.
No networking, namespace entry, subprocess commands or actual firewall operations.
"""
from contextlib import contextmanager
from datetime import timedelta
from concurrent.futures import ThreadPoolExecutor
import json
import threading
from types import SimpleNamespace
from uuid import UUID

import pytest
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from evidence_first_soc.policy import authorization as auth
from evidence_first_soc.policy import lab_tcp as lab
from evidence_first_soc.policy.lab_tcp_lifecycle import Engine, Journal
from test_authorization import bundle, accepted, NOW


class FakeClock:
    def __init__(self):self.at=NOW;self.tick=1000.0
    def utc(self):return self.at
    def monotonic(self):return self.tick
    def advance(self,seconds):self.at+=timedelta(seconds=seconds);self.tick+=seconds


class FakeBackend:
    mode='TEST_DOUBLE'
    def __init__(self,enrollment,clock):
        self.enrollment=enrollment;self.clock=clock;self.owner=None;self.expires=None
        self.calls=[];self.snapshots=0;self.entry=True;self.entry_identity=enrollment.namespace
        self.snapshot_changes={};self.fail_enter=False;self.lost_ack=False;self.lose_namespace=False
        self.unrelated={'other-table':'unchanged'};self.commit_hook=lambda:None;self.opened=[]
    @contextmanager
    def pinned_session(self,enrollment):
        if self.fail_enter or self.lose_namespace:raise OSError('cannot enter/resolve pinned namespace')
        assert enrollment==self.enrollment
        self.opened.append(enrollment.namespace)
        # One retained session, never reopen namespace names between validation/apply.
        session=SimpleNamespace(entered_namespace=self.entry_identity,entry_verified=self.entry,
                                inspect=self.inspect,insert=self.insert,remove=self.remove)
        yield session
    def inspect(self):
        self.snapshots+=1
        if self.expires is not None and self.clock.monotonic()>=self.expires:self.owner=None;self.expires=None
        value=dict(namespace=self.enrollment.namespace,loopback_only=True,no_routes=True,target_listener=True,
                   control_listener=True,no_ipv6_target_listener=True,template_sha256=lab.TEMPLATE_HASH,
                   element_owner=self.owner,remaining_seconds=max(0,self.expires-self.clock.monotonic()) if self.owner else None)
        value.update(self.snapshot_changes)
        return lab.Snapshot(**value)
    def insert(self,request):
        assert request.operation=='INSERT_ONCE' and request.timeout_seconds==10
        assert request.namespace==self.enrollment.namespace
        if self.owner is not None:raise ValueError('insert must never replace/refresh')
        self.calls.append(request);self.owner=request.owner_key;self.expires=self.clock.monotonic()+10
        self.commit_hook()
        if self.lost_ack:raise TimeoutError('lost acknowledgement')
    def remove(self,request):
        assert request.operation=='REMOVE_ONLY' and request.timeout_seconds is None
        assert request.namespace==self.enrollment.namespace
        if request.owner_key!=self.owner:raise ValueError('wrong owned object')
        self.calls.append(request);self.owner=None;self.expires=None


@pytest.fixture(autouse=True)
def effects_forbidden(monkeypatch):
    import subprocess,os,socket,signal,shutil
    def forbidden(*args,**kwargs):pytest.fail('actual OS/network/privileged action reached')
    for name in ['Popen','run','call','check_call','check_output']:monkeypatch.setattr(subprocess,name,forbidden)
    for name in ['system','kill','killpg','execve','posix_spawn','setuid','setgid','setresuid','setresgid']:
        monkeypatch.setattr(os,name,forbidden)
    if hasattr(os,'setns'):monkeypatch.setattr(os,'setns',forbidden)
    if hasattr(os,'unshare'):monkeypatch.setattr(os,'unshare',forbidden)
    for name in ['raise_signal','pthread_kill','signal']:monkeypatch.setattr(signal,name,forbidden)
    monkeypatch.setattr(socket,'socket',forbidden);monkeypatch.setattr(socket,'create_connection',forbidden)
    monkeypatch.setattr(shutil,'move',forbidden)
    from evidence_first_soc.policy import DisabledExecutor
    monkeypatch.setattr(DisabledExecutor,'execute',forbidden)
    # SQLite/temp-file persistence is permitted. No kernel adapter exists to bypass traps.


@pytest.fixture
def action(bundle,tmp_path):
    enrollment=lab.Enrollment(namespace=lab.NamespaceIdentity(device=7,inode=222,instance=UUID(int=1),boot=UUID(int=2)),
                             management_namespace_device=7,management_namespace_inode=111)
    config=lab.Configuration(enrollment=enrollment,scenario=lab.Scenario(response_policy_id='development.fresh-openat.require-review'),
        executor=lab.ExecutorPolicy(policy_id='TEST-ONLY.executor',version='1'),
        trust=lab.TrustPolicy(policy_id='TEST-ONLY.trust',version='1',trusted_approvers=(auth.TrustedApprover(
            approver_id='TEST-ONLY-reviewer',public_key_hex=bundle.public),)))
    clock=FakeClock();backend=FakeBackend(enrollment,clock);journal=Journal.initialize(tmp_path/'journal')
    current=[config];engine=Engine(journal,lambda:current[0],backend,bundle.store,clock=clock)
    proposal=lab.create_proposal(bundle.request.response_decision_id,config,bundle.store)
    request=lab.create_request(proposal,config,NOW,NOW+timedelta(seconds=100),NOW+timedelta(seconds=60),'01'*16)
    value=sign(bundle,request)
    return SimpleNamespace(bundle=bundle,config=config,current=current,clock=clock,backend=backend,journal=journal,
                           engine=engine,proposal=proposal,request=request,value=value)


def sign(bundle,request,decision='APPROVE',**updates):
    signed=lab.Signed(request_id=request.request_id,request_sha256=auth.sha(auth.encoded(request)),
        proposal_id=request.proposal.proposal_id,proposal_sha256=auth.sha(auth.encoded(request.proposal)),
        approver_id='TEST-ONLY-reviewer',public_key_sha256=auth.sha(bytes.fromhex(bundle.public)),decision=decision,
        issued_at=NOW,expires_at=request.expires_at_ceiling,**updates)
    signature=bundle.key.sign(lab.signing_bytes(signed)).hex()
    return lab.envelope(request,signed,signature)


def test_positive_exact_request_and_receipt(action):
    a=action
    assert lab.verify(a.value,a.config,a.bundle.store,NOW).state=='AUTHORIZED'
    assert a.proposal.decision=='PROPOSE_ACTION' and a.proposal.rationale.startswith('Explicit operator')
    assert a.proposal.evidence_references['provenance']
    assert a.proposal.parameters.destination_port==18080
    result=a.engine.apply(a.value)
    assert result.state=='APPLIED' and result.backend=='TEST_DOUBLE'
    assert result.actual_kernel_application=='UNVERIFIED' and result.intended_denial_observed=='NOT_TESTED'
    assert result.system_change is False and result.enforcement_state=='NOT_EXECUTED'
    request=a.backend.calls[0]
    assert request==lab.request_for(a.value,a.config.enrollment,'INSERT_ONCE')
    assert request.template.initial_syn_without_ack_only and request.template.family=='ip'
    assert request.template.chain_policy=='accept' and request.template.packet_timeout_refresh is False
    assert len(a.backend.opened)==1
    assert a.engine.explain(result)['restoration']=='NOT_TESTED'
    with pytest.raises(TypeError):bool(result)


def test_canonical_signing_and_versions(action):
    a=action;s=a.value.signed;value=s.model_dump(mode='json')
    assert lab.signing_bytes(value)==lab.signing_bytes(dict(reversed(list(value.items()))))
    assert lab.signing_bytes(s).startswith(lab.DOMAIN) and lab.DOMAIN!=auth.DOMAIN
    assert lab.create_proposal(a.proposal.response_decision_id,a.config,a.bundle.store)==a.proposal
    assert lab.create_request(a.proposal,a.config,NOW,NOW+timedelta(seconds=100),NOW+timedelta(seconds=60),'01'*16)==a.request
    path=lab.save_envelope(a.value,a.bundle.store);assert lab.load_envelope(path)==a.value
    with pytest.raises(TypeError):bool(lab.verify(a.value,a.config,a.bundle.store,NOW))


@pytest.mark.parametrize('field,value',[('duration_seconds',9),('duration_seconds',30),('duration_seconds',True),
    ('destination_port',18081),('destination_port','18080'),('destination_address','192.168.122.250'),
    ('protocol','UDP'),('address_family','IPv6'),('target_id','other')])
def test_parameter_changes_closed(action,field,value):
    params=action.proposal.parameters.model_dump(mode='json');params[field]=value
    with pytest.raises(ValueError):lab.Parameters.model_validate(params)
    with pytest.raises(ValueError):lab.ElementRequest.model_validate({'operation':'REMOVE_ONLY','namespace':action.config.enrollment.namespace,
                                  'owner_key':lab.key_for(action.value),'timeout_seconds':10})


@pytest.mark.parametrize('field',['request_sha256','proposal_sha256','public_key_sha256','approver_id'])
def test_signed_binding_tamper(action,field):
    a=action;value=a.value.model_dump(mode='json');value['signed'][field]='unknown' if field=='approver_id' else '00'*32
    result=a.engine.apply(value);assert result.state=='REFUSED' and result.verification.state=='INVALID'
    assert not a.backend.calls


def test_signature_trust_policy_and_response_tamper(action):
    a=action
    bad=a.value.model_copy(update={'signature_hex':'00'*64})
    assert a.engine.apply(bad).verification.state=='INVALID'
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key=Ed25519PrivateKey.generate();foreign=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
    a.current[0]=a.config.model_copy(update={'trust':a.config.trust.model_copy(update={'trusted_approvers':(
        auth.TrustedApprover(approver_id='TEST-ONLY-reviewer',public_key_hex=foreign),)})})
    assert a.engine.apply(a.value).verification.state=='INVALID'
    a.current[0]=a.config.model_copy(update={'executor':a.config.executor.model_copy(update={'version':'2'})})
    assert a.engine.apply(a.value).verification.state=='INVALID'
    a.current[0]=a.config
    path=auth.response_path(a.bundle.store,a.proposal.response_decision_id);path.chmod(0o600);path.write_bytes(path.read_bytes()+b' ')
    assert a.engine.apply(a.value).verification.state=='INVALID'
    assert not a.backend.calls


@pytest.mark.parametrize('scope',['review','simulation'])
def test_current_legacy_scopes_insufficient(action,scope):
    a=action
    if scope=='review':path,_=accepted(a.bundle);raw=a.bundle.policy_bytes
    else:
        raw=auth.encoded(dict(a.bundle.policy,policy_id='TEST-ONLY.sim',allowed_scope=auth.SIMULATION_SCOPE,permitted_action_classes=['SIMULATE_CONTAINMENT']))
        reqpath,req=auth.create_request(a.proposal.response_decision_id,raw,a.bundle.store,clock=lambda:NOW,nonce='02'*16)
        from test_authorization import signed
        b=SimpleNamespace(**dict(a.bundle.__dict__,request=req,request_path=reqpath))
        payload,sig=signed(b,approval_scope=auth.SIMULATION_SCOPE,proposed_action_class='SIMULATE_CONTAINMENT')
        path,_=auth.accept_signed(reqpath,payload,sig,raw,a.bundle.store,clock=lambda:NOW)
    assert auth.verify_authorization(path,raw,a.bundle.store,clock=lambda:NOW).authorization_state=='AUTHORIZED'
    assert lab.verify_legacy_scope(path,raw,a.bundle.store,NOW).state=='SCOPE_INSUFFICIENT'
    rejected=a.engine.reject_legacy_authorization(path,raw,NOW)
    assert rejected.state=='REFUSED' and rejected.verification.state=='SCOPE_INSUFFICIENT'
    assert not a.backend.calls


def test_denial_expiration_and_no_backend(action):
    a=action
    denied=sign(a.bundle,a.request,'DENY')
    assert a.engine.apply(denied).verification.state=='DENIED'
    a.clock.advance(100)
    assert a.engine.apply(a.value).verification.state=='EXPIRED'
    assert not a.backend.calls


@pytest.mark.parametrize('phase',['after_reservation','before_application'])
def test_expiry_between_checks(action,phase):
    a=action
    a.engine.checkpoint=lambda name:a.clock.advance(100) if name==phase else None
    result=a.engine.apply(a.value)
    assert result.state=='REFUSED' and not a.backend.calls
    assert a.engine.apply(a.value)==result


@pytest.mark.parametrize('delta',['rollback','jump','monotonic'])
def test_clock_discontinuity(action,delta):
    a=action
    def change(name):
        if name!='after_reservation':return
        if delta=='rollback':a.clock.at-=timedelta(seconds=1)
        elif delta=='jump':a.clock.at+=timedelta(seconds=2)
        else:a.clock.tick-=1
    a.engine.checkpoint=change
    assert a.engine.apply(a.value).state=='REFUSED' and not a.backend.calls


def test_latest_start_lifetime_and_remaining_budget(action):
    a=action
    for expiry,start in [(NOW+timedelta(seconds=121),NOW+timedelta(seconds=60)),
                         (NOW+timedelta(seconds=75),NOW+timedelta(seconds=60)),
                         (NOW+timedelta(seconds=100),NOW+timedelta(seconds=61))]:
        with pytest.raises(ValueError):lab.create_request(a.proposal,a.config,NOW,expiry,start,'03'*16)
    a.clock.advance(61)
    result=a.engine.apply(a.value);assert result.state=='REFUSED' and not a.backend.calls


@pytest.mark.parametrize('change',['boot','instance','inode','management','entry','enter-error','loopback','route','listener'])
def test_target_entry_and_namespace_safety(action,change):
    a=action;namespace=a.config.enrollment.namespace
    if change in ['boot','instance','inode']:
        field={'boot':'boot','instance':'instance','inode':'inode'}[change]
        altered=namespace.model_copy(update={field:333 if change=='inode' else UUID(int=9)})
        a.backend.entry_identity=altered
    elif change=='management':
        with pytest.raises(ValueError):lab.Enrollment(namespace=namespace,management_namespace_device=7,management_namespace_inode=222)
        return
    elif change=='entry':a.backend.entry=False
    elif change=='enter-error':a.backend.fail_enter=True
    elif change=='loopback':a.backend.snapshot_changes={'loopback_only':False}
    elif change=='route':a.backend.snapshot_changes={'no_routes':False}
    else:a.backend.snapshot_changes={'target_listener':False}
    assert a.engine.apply(a.value).state=='UNKNOWN' and not a.backend.calls


def test_enrollment_changed_after_reservation(action):
    a=action
    def change(name):
        if name=='after_reservation':
            ns=a.config.enrollment.namespace.model_copy(update={'instance':UUID(int=8)})
            a.current[0]=a.config.model_copy(update={'enrollment':a.config.enrollment.model_copy(update={'namespace':ns})})
    a.engine.checkpoint=change
    assert a.engine.apply(a.value).state=='REFUSED' and not a.backend.calls


def test_duplicate_concurrent_no_refresh_and_conflict(action):
    a=action;barrier=threading.Barrier(4)
    def apply():
        barrier.wait();return a.engine.apply(a.value)
    with ThreadPoolExecutor(max_workers=4) as pool:results=list(pool.map(lambda _:apply(),range(4)))
    assert all(r==results[0] for r in results) and results[0].state=='APPLIED'
    expiry=a.backend.expires
    a.clock.advance(3);assert a.engine.apply(a.value)==results[0]
    assert len(a.backend.calls)==1 and a.backend.expires==expiry
    new=lab.create_request(a.proposal,a.config,NOW,NOW+timedelta(seconds=100),NOW+timedelta(seconds=60),'04'*16)
    assert 'CONFLICT' in a.engine.apply(sign(a.bundle,new)).reason and len(a.backend.calls)==1


class Crash(BaseException):pass


@pytest.mark.parametrize('phase',['before_reservation_persistence','after_reservation','after_application','before_receipt_persistence'])
def test_crash_boundaries_and_reconciliation(action,phase):
    a=action;calls=[0]
    def crash(name):
        if name==phase:
            calls[0]+=1
            # First receipt update is final INTENT, second is post-application.
            if phase!='before_receipt_persistence' or calls[0]==2:raise Crash(name)
    a.engine.checkpoint=crash
    with pytest.raises(Crash):a.engine.apply(a.value)
    a.engine.checkpoint=lambda name:None
    if phase=='before_reservation_persistence':
        assert not a.backend.calls
        assert a.engine.recover(lab.key_for(a.value)).state=='UNKNOWN'
        assert a.engine.apply(a.value).state=='APPLIED' # no reservation, no possible effect
    else:
        calls_before=len(a.backend.calls)
        assert a.engine.apply(a.value).state=='RESERVED' # consume; no implicit retry
        recovered=a.engine.recover(lab.key_for(a.value))
        assert recovered.state==('NO_ACTIVE_BLOCK' if phase=='after_reservation' else 'RECOVERED_ACTIVE')
        assert len(a.backend.calls)==calls_before
        a.clock.advance(11)
        assert a.engine.recover(lab.key_for(a.value)).state=='NO_ACTIVE_BLOCK'
        assert len(a.backend.calls)==calls_before


def test_lost_ack_and_late_completion_unknown(action):
    a=action;a.backend.lost_ack=True
    result=a.engine.apply(a.value);assert result.state=='UNKNOWN' and len(a.backend.calls)==1
    assert a.engine.apply(a.value)==result
    assert a.engine.recover(lab.key_for(a.value)).state=='RECOVERED_ACTIVE'
    a.clock.advance(11)
    assert a.engine.recover(lab.key_for(a.value)).state=='NO_ACTIVE_BLOCK'
    assert len(a.backend.calls)==1


def test_overdue_ack(action):
    a=action;a.backend.commit_hook=lambda:a.clock.advance(90)
    assert a.engine.apply(a.value).state=='UNKNOWN'
    assert len(a.backend.calls)==1


def test_remove_only_after_expired_approval_and_unrelated_state(action):
    a=action;applied=a.engine.apply(a.value)
    # Synthetic clock to expiration without expiring fake kernel element: removal
    # still requires no new approval and cannot insert. Target identity remains pinned.
    a.clock.at+=timedelta(seconds=100)
    result=a.engine.recover(lab.key_for(a.value),remove=True)
    assert result.state=='RESTORED' and result.connection_restoration=='NOT_TESTED'
    assert [x.operation for x in a.backend.calls]==['INSERT_ONCE','REMOVE_ONLY']
    assert a.backend.unrelated=={'other-table':'unchanged'}
    assert a.engine.apply(a.value).state=='RESTORED'


def test_recovery_wrong_owner_replaced_namespace_and_disappearance(action):
    a=action;a.engine.apply(a.value)
    a.backend.owner='foreign';assert a.engine.recover(lab.key_for(a.value),remove=True).state=='UNKNOWN_CONFLICT'
    assert len(a.backend.calls)==1
    a.backend.owner=lab.key_for(a.value);a.backend.lose_namespace=True
    assert a.engine.recover(lab.key_for(a.value),remove=True).state=='UNKNOWN'
    a.backend.lose_namespace=False
    e=a.config.enrollment.model_copy(update={'namespace':a.config.enrollment.namespace.model_copy(update={'instance':UUID(int=8)})})
    a.current[0]=a.config.model_copy(update={'enrollment':e})
    assert a.engine.recover(lab.key_for(a.value),remove=True).state=='UNKNOWN'
    e=a.config.enrollment.model_copy(update={'namespace':a.config.enrollment.namespace.model_copy(update={'boot':UUID(int=9)})})
    a.current[0]=a.config.model_copy(update={'enrollment':e})
    assert a.engine.recover(lab.key_for(a.value),remove=True).state=='BOOT_CHANGED' and len(a.backend.calls)==1


def test_disable_race_and_restart_latch(action):
    a=action;started=threading.Event();finish=threading.Event()
    def hold():started.set();assert finish.wait(5)
    a.backend.commit_hook=hold
    with ThreadPoolExecutor(max_workers=2) as pool:
        applying=pool.submit(a.engine.apply,a.value);assert started.wait(5)
        disabling=pool.submit(a.engine.emergency_disable);finish.set()
        assert applying.result().state=='APPLIED';assert disabling.result()[0].state=='RESTORED'
    restarted=Engine(Journal(a.journal.root),lambda:a.config,a.backend,a.bundle.store,clock=a.clock)
    request=lab.create_request(a.proposal,a.config,NOW,NOW+timedelta(seconds=100),NOW+timedelta(seconds=60),'05'*16)
    assert restarted.apply(sign(a.bundle,request)).reason=='EMERGENCY_DISABLED'
    assert len(a.backend.calls)==2


def test_disable_wins_race_no_apply(action):
    a=action;a.engine.emergency_disable()
    assert a.engine.apply(a.value).reason=='EMERGENCY_DISABLED' and not a.backend.calls


@pytest.mark.parametrize('failure',['missing','corrupt','semantic','lock-symlink'])
def test_state_corruption_fails_closed(action,failure,tmp_path):
    a=action;a.engine.apply(a.value)
    path=a.journal.root/'journal.sqlite'
    if failure=='missing':path.unlink()
    elif failure=='corrupt':path.write_bytes(b'broken')
    elif failure=='semantic':
        import sqlite3
        with sqlite3.connect(path) as db:db.execute('DELETE FROM operations')
    else:
        lock=a.journal.root/'lock';lock.unlink();lock.symlink_to(tmp_path/'other')
    assert a.engine.apply(a.value).state=='UNKNOWN'
    assert a.engine.recover(lab.key_for(a.value),remove=True).state=='UNKNOWN'
    assert len(a.backend.calls)==1


def test_historical_replay_and_receipt_tampering(action):
    a=action;result=a.engine.apply(a.value);calls=len(a.backend.calls)
    a.clock.advance(110)
    replay=a.engine.replay_receipt(result,a.value,a.config,NOW)
    assert replay['artifact']['verification']['state']=='AUTHORIZED'
    assert replay['currently_executable'] is False and not replay['backend_invoked']
    assert lab.verify(a.value,a.config,a.bundle.store,a.clock.utc()).state=='EXPIRED'
    assert len(a.backend.calls)==calls
    with pytest.raises(ValueError):a.engine.replay_receipt(result.model_copy(update={'state':'RESTORED'}),a.value,a.config,NOW)


def test_deployment_guard_and_dependency_failure(action,monkeypatch):
    a=action
    with pytest.raises(ValueError,match='DEPLOYMENT_UNAVAILABLE'):
        Engine(a.journal,lambda:a.config,SimpleNamespace(mode='REAL'),a.bundle.store)
    import builtins
    original=builtins.__import__
    def absent(name,*args,**kwargs):
        if name.startswith('cryptography'):raise ImportError('TEST missing crypto')
        return original(name,*args,**kwargs)
    monkeypatch.setattr(builtins,'__import__',absent)
    assert a.engine.apply(a.value).verification.state=='FEATURE_UNAVAILABLE'
    assert not a.backend.calls


def test_conflicting_concurrent_authorizations(action):
    a=action;barrier=threading.Barrier(2)
    request=lab.create_request(a.proposal,a.config,NOW,NOW+timedelta(seconds=100),NOW+timedelta(seconds=60),'06'*16)
    other=sign(a.bundle,request)
    def apply(value):barrier.wait();return a.engine.apply(value)
    with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(apply,[a.value,other]))
    assert sorted(r.state for r in results)==['APPLIED','REFUSED'] and len(a.backend.calls)==1


def test_final_namespace_and_set_change_no_backend(action):
    a=action
    def change(name):
        if name=='before_application':a.backend.snapshot_changes={'namespace':a.config.enrollment.namespace.model_copy(update={'inode':555})}
    a.engine.checkpoint=change
    assert a.engine.apply(a.value).state=='UNKNOWN' and not a.backend.calls


def test_final_conflicting_element_no_refresh(action):
    a=action
    def change(name):
        if name=='before_application':a.backend.owner='foreign';a.backend.expires=a.clock.monotonic()+10
    a.engine.checkpoint=change
    assert a.engine.apply(a.value).state=='UNKNOWN_CONFLICT' and not a.backend.calls


def test_failed_removal_and_disable_remain_unknown_and_latched(action):
    a=action;a.engine.apply(a.value)
    def fail(request):raise OSError('remove acknowledgement unavailable')
    a.backend.remove=fail
    assert a.engine.emergency_disable()[0].state=='UNKNOWN'
    request=lab.create_request(a.proposal,a.config,NOW,NOW+timedelta(seconds=100),NOW+timedelta(seconds=60),'07'*16)
    assert a.engine.apply(sign(a.bundle,request)).reason=='EMERGENCY_DISABLED'
    assert len(a.backend.calls)==1


def test_disappearance_before_recovery_never_remove(action):
    a=action;a.engine.apply(a.value);a.backend.entry=False
    before=a.backend.snapshots
    assert a.engine.recover(lab.key_for(a.value),remove=True).state=='UNKNOWN'
    assert len(a.backend.calls)==1 and a.backend.snapshots==before


def test_clock_anomaly_reconciliation_does_not_refresh(action):
    a=action;a.engine.apply(a.value);a.clock.at-=timedelta(seconds=2)
    assert a.engine.recover(lab.key_for(a.value)).state=='UNKNOWN'
    assert len(a.backend.calls)==1


def test_emergency_disable_with_missing_state_reports_unknown(action):
    a=action;(a.journal.root/'journal.sqlite').unlink()
    assert a.engine.emergency_disable()[0].state=='UNKNOWN'
    assert not a.backend.calls


def test_untrusted_envelope_fields_and_invalid_model_copy(action):
    a=action;raw=a.value.model_dump(mode='json');raw['trusted_policy']=a.config.trust.model_dump(mode='json')
    assert a.engine.apply(raw).state=='UNKNOWN' and not a.backend.calls
    invalid=a.proposal.parameters.model_copy(update={'duration_seconds':30})
    proposal=a.proposal.model_copy(update={'parameters':invalid})
    value=a.value.model_copy(update={'request':a.request.model_copy(update={'proposal':proposal})})
    assert a.engine.apply(value).state=='UNKNOWN' and not a.backend.calls


def test_policy_change_at_last_check_no_backend(action):
    a=action
    def change(name):
        if name=='before_application':a.current[0]=a.config.model_copy(update={'executor':a.config.executor.model_copy(update={'version':'2'})})
    a.engine.checkpoint=change
    assert a.engine.apply(a.value).state=='REFUSED' and not a.backend.calls


def test_receipt_and_envelope_export_no_private_material(action):
    a=action;result=a.engine.apply(a.value)
    from evidence_first_soc.endpoint_v1.handoff import publish
    path=a.bundle.store.root/'lab-tcp'/result.receipt_id/'receipt.json'
    publish(path,auth.encoded(result));assert 'PRIVATE KEY' not in path.read_text()
    assert a.value.signed.public_key_sha256 and 'private' not in a.value.model_dump()


@pytest.mark.parametrize('name,model',[('lab_tcp_proposal',lab.Proposal),('lab_tcp_request',lab.Request),
    ('lab_tcp_envelope',lab.Envelope),('lab_tcp_configuration',lab.Configuration),
    ('lab_tcp_element_request',lab.ElementRequest)])
def test_schemas(name,model):
    from pathlib import Path
    assert json.loads((Path(__file__).parents[2]/'schemas'/(name+'.schema.json')).read_text())==model.model_json_schema()


def test_receipt_schema():
    from pathlib import Path
    from evidence_first_soc.policy.lab_tcp_lifecycle import Receipt
    assert json.loads((Path(__file__).parents[2]/'schemas/lab_tcp_receipt.schema.json').read_text())==Receipt.model_json_schema()


def test_new_signature_cannot_reuse_consumed_request_episode(action):
    a=action;a.engine.apply(a.value);a.clock.advance(11)
    assert a.engine.recover(lab.key_for(a.value)).state=='NO_ACTIVE_BLOCK'
    updated=a.value.signed.model_copy(update={'issued_at':NOW+timedelta(seconds=1)})
    another=lab.envelope(a.request,updated,a.bundle.key.sign(lab.signing_bytes(updated)).hex())
    assert lab.verify(another,a.config,a.bundle.store,a.clock.utc()).state=='AUTHORIZED'
    assert 'episode already consumed' in a.engine.apply(another).reason
    assert len(a.backend.calls)==1


def test_insert_deadlines_and_removal_no_expiry_gate(action):
    a=action
    insert=lab.request_for(a.value,a.config.enrollment,'INSERT_ONCE')
    assert insert.latest_start_at==a.request.latest_start_at and insert.effect_must_end_before==a.value.signed.expires_at
    remove=lab.request_for(a.value,a.config.enrollment,'REMOVE_ONLY')
    assert remove.latest_start_at is None and remove.effect_must_end_before is None
