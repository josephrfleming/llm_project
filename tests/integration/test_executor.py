"""Synthetic state and ephemeral TEST-ONLY signing keys; no OS action side effects."""
from datetime import timedelta
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
pytest.importorskip('cryptography')
from evidence_first_soc.cli import main
from evidence_first_soc.policy import authorization as auth
from evidence_first_soc.policy import executor as ex
from evidence_first_soc.policy import response
from test_authorization import bundle, signed, accepted, NOW

POLICY=Path(__file__).parents[2]/'docs/development/executor-policy.json'


@pytest.fixture
def sim(bundle):
    values=dict(bundle.__dict__)
    values['policy']=dict(bundle.policy,policy_id='development.TEST-ONLY.simulation',
        allowed_scope=auth.SIMULATION_SCOPE,permitted_action_classes=['SIMULATE_CONTAINMENT'])
    values['policy_bytes']=(json.dumps(values['policy'],indent=2)+'\n').encode()
    values['request_path'],values['request']=auth.create_request(bundle.request.response_decision_id,
        values['policy_bytes'],bundle.store,clock=lambda:NOW,nonce='02'*16)
    sim=SimpleNamespace(**values)
    payload,sig=signed(sim,approval_scope=auth.SIMULATION_SCOPE,proposed_action_class='SIMULATE_CONTAINMENT')
    sim.authorization_path,sim.authorization=auth.accept_signed(sim.request_path,payload,sig,sim.policy_bytes,sim.store,clock=lambda:NOW)
    sim.executor_policy=POLICY.read_bytes()
    decision=response.replay(Path(sim.response['receipt']),sim.store)
    sim.state=ex.SyntheticState(synthetic=True,target=ex.target_for(decision,sim.store),target_present=True,simulation_enabled=True,observed_at=NOW)
    sim.provider=ex.StaticSyntheticProvider(sim.state)
    return sim


def plan(sim,clock=lambda:NOW,provider=None,action='SIMULATE_CONTAINMENT',policy=None,authorization_id=None):
    return ex.create_plan(sim.request.response_decision_id,authorization_id or sim.authorization.authorization_id,
        sim.executor_policy if policy is None else policy,sim.policy_bytes,action,
        provider or sim.provider,sim.store,clock=clock)


def simulate(sim,path,clock=lambda:NOW,provider=None):
    return ex.simulate(path,sim.executor_policy,sim.policy_bytes,provider or sim.provider,sim.store,clock=clock)


def test_review_scope_rejected_without_plan(bundle):
    authorization_path,authorization=accepted(bundle)
    state=ex.SyntheticState(synthetic=True,target=ex.target_for(response.replay(Path(bundle.response['receipt']),bundle.store),bundle.store),
        target_present=True,simulation_enabled=True,observed_at=NOW)
    for now in [NOW,NOW+timedelta(seconds=900)]:
        path,result=ex.create_plan(bundle.request.response_decision_id,authorization.authorization_id,POLICY.read_bytes(),
            bundle.policy_bytes,'SIMULATE_CONTAINMENT',ex.StaticSyntheticProvider(state),bundle.store,clock=lambda:now)
        assert path is None and result.state=='AUTHORIZATION_SCOPE_INSUFFICIENT'
        assert result.authorization_verification.authorization_state in ('AUTHORIZED','EXPIRED')
    assert not (bundle.store.root/'executor/plans').exists()


def test_positive_plan_simulation_replay_and_ids(sim):
    path,result=plan(sim)
    assert result.state=='READY'
    first=path.read_bytes()
    assert plan(sim)[0]==path and path.read_bytes()==first
    plan_model=ex.load_plan(path,sim.executor_policy,sim.policy_bytes,sim.store)
    assert plan_model.enforcement_allowed is False and plan_model.backend=='SIMULATED'
    receipt_path,receipt=simulate(sim,path)
    assert receipt.result=='SIMULATED_SUCCESS' and receipt.system_change is False
    assert receipt.enforcement_state=='NOT_EXECUTED' and len(receipt.preflight_checks)==2
    assert simulate(sim,path)[0]==receipt_path
    replay=ex.replay_receipt(receipt_path,sim.executor_policy,sim.policy_bytes,sim.store,clock=lambda:NOW)
    assert replay['historical_valid'] is True and replay['currently_executable'] is False
    historical=ex.replay_receipt(receipt_path,sim.executor_policy,sim.policy_bytes,sim.store,clock=lambda:NOW+timedelta(seconds=900))
    assert historical['current_authorization']['authorization_state']=='EXPIRED'
    with pytest.raises(TypeError):bool(result)


def test_denial_and_expiry(sim):
    path,result=plan(sim,clock=lambda:NOW+timedelta(seconds=300))
    assert path is None and result.state=='EXPIRED'
    payload,sig=signed(sim,'DENY',approval_scope=auth.SIMULATION_SCOPE,proposed_action_class='SIMULATE_CONTAINMENT')
    _,denied=auth.accept_signed(sim.request_path,payload,sig,sim.policy_bytes,sim.store,clock=lambda:NOW)
    assert plan(sim,authorization_id=denied.authorization_id)[1].state=='DENIED'


@pytest.mark.parametrize('field,value',[('target_present',False),('simulation_enabled',False),
    ('observed_at',NOW-timedelta(seconds=31)),('observed_at',NOW+timedelta(seconds=1))])
def test_precondition_failure_before_backend(sim,monkeypatch,field,value):
    path,_=plan(sim)
    changed=sim.state.model_copy(update={field:value})
    provider=ex.StaticSyntheticProvider(changed)
    assert plan(sim,provider=provider)[1].state=='PRECONDITION_FAILED'
    monkeypatch.setattr(ex,'simulated_marker',lambda *args:pytest.fail('backend reached after failed preconditions'))
    receipt_path,receipt=simulate(sim,path,provider=provider)
    assert receipt.result=='REFUSED' and receipt.replay_metadata['backend_invocation_count']==0
    assert ex.replay_receipt(receipt_path,sim.executor_policy,sim.policy_bytes,sim.store,clock=lambda:NOW)['historical_valid']


@pytest.mark.parametrize('field',['candidate_id','case_id','process_ref','source_scope'])
def test_target_identity_change(sim,field):
    values=sim.state.target.model_dump(mode='json')
    if field=='source_scope':values[field]['boot']='changed-boot'
    else:values[field]='changed'
    state=sim.state.model_copy(update={'target':ex.TargetIdentity.model_validate(values)})
    assert plan(sim,provider=ex.StaticSyntheticProvider(state))[1].state=='PRECONDITION_FAILED'


def test_second_revalidation_prevents_toctou(sim,monkeypatch):
    path,_=plan(sim)
    calls=[]
    class ChangingProvider:
        def snapshot(self):
            calls.append(1)
            return sim.state if len(calls)==1 else sim.state.model_copy(update={'target_present':False})
    monkeypatch.setattr(ex,'simulated_marker',lambda *a:pytest.fail('backend invoked after target changed'))
    _,receipt=simulate(sim,path,provider=ChangingProvider())
    assert receipt.result=='REFUSED' and len(receipt.preflight_checks)==2
    times=iter([NOW,NOW,NOW+timedelta(seconds=300),NOW+timedelta(seconds=300)])
    _,expired=simulate(sim,path,clock=lambda:next(times))
    assert expired.result=='EXPIRED' and expired.replay_metadata['backend_invocation_count']==0


def test_policy_allowlists_and_changes(sim):
    path,_=plan(sim)
    changed=json.loads(sim.executor_policy);changed['version']='1.0.1'
    raw=json.dumps(changed).encode()
    new_path,new_result=plan(sim,policy=raw)
    assert new_path!=path and new_result.state=='READY'
    with pytest.raises(ValueError):ex.load_plan(path,raw,sim.policy_bytes,sim.store)
    for action in ['kill','NOOP_REVIEW_MARKER','sudo anything']:
        assert plan(sim,action=action)[1].state=='NOT_APPLICABLE'
    for field,values in [('allowed_action_classes',[]),('allowed_response_policy_ids',['other']),
                         ('allowed_authorization_policy_ids',['other']),('required_source_profiles',['other'])]:
        changed=json.loads(sim.executor_policy);changed[field]=values
        assert plan(sim,policy=json.dumps(changed).encode())[1].state=='NOT_APPLICABLE'
    changed=json.loads(sim.executor_policy);changed['maximum_authorization_lifetime_seconds']=299
    assert plan(sim,policy=json.dumps(changed).encode())[1].state=='EXPIRED'


@pytest.mark.parametrize('target',['authorization','response','source','case','plan','receipt','executor-policy',
    'authorization-policy','state','signature','candidate-index'])
def test_tamper_fails_closed(sim,target):
    path,_=plan(sim);receipt_path,_=simulate(sim,path)
    if target=='authorization':p=sim.authorization_path;raw=p.read_bytes()+b' '
    elif target=='response':p=Path(sim.response['receipt']);raw=p.read_bytes()+b' '
    elif target=='source':p=next((sim.store.root/'endpoint').glob('*/source.jsonl'));raw=b'{}\n'
    elif target=='case':
        p=next((sim.store.root/'endpoint').glob('*/endpoint_case_*.json'));raw=b'{}'
    elif target=='plan':p=path;raw=p.read_bytes()+b' '
    elif target=='receipt':p=receipt_path;raw=p.read_bytes()+b' '
    elif target=='executor-policy':p=path.parent/'policy.json';raw=p.read_bytes()+b' '
    elif target=='authorization-policy':p=path.parent/'authorization-policy.json';raw=p.read_bytes()+b' '
    elif target=='state':p=path.parent/'state.json';raw=p.read_bytes()+b' '
    elif target=='signature':p=sim.authorization_path.parent/'signature.hex';raw=b'00'*64+b'\n'
    else:p=next((sim.store.root/'candidates').glob('*.json'));raw=b'{}'
    p.chmod(0o600);p.write_bytes(raw)
    with pytest.raises(ValueError):ex.replay_receipt(receipt_path,sim.executor_policy,sim.policy_bytes,sim.store,clock=lambda:NOW)
    if target in ('authorization','response','source','case','signature','candidate-index'):
        assert plan(sim)[1].state=='INVALID'


def test_malformed_and_dependency_failure(sim,monkeypatch,tmp_path):
    import builtins,cryptography
    original_import=builtins.__import__
    def unavailable(name,*args,**kwargs):
        if name.startswith('cryptography'):raise ImportError('TEST missing optional dependency')
        return original_import(name,*args,**kwargs)
    with monkeypatch.context() as patch:
        patch.setattr(builtins,'__import__',unavailable)
        assert plan(sim)[1].state=='FEATURE_UNAVAILABLE'
    with monkeypatch.context() as patch:
        patch.setattr(cryptography,'__version__','51.0.0')
        assert plan(sim)[1].state=='FEATURE_UNAVAILABLE'
    for updates in [dict(backend='REAL'),dict(development_only=False),dict(required_authorization_scope=auth.SCOPE),
                    dict(allowed_response_policy_ids=['*']),dict(allowed_action_classes=['kill'])]:
        with pytest.raises(ValueError):ex.executor_policy(json.dumps(dict(json.loads(sim.executor_policy),**updates)).encode())
    assert plan(sim,policy=b'{}')[1].state=='INVALID'
    with pytest.raises(ValueError):ex.Action.model_validate({'action_type':'SIMULATE_CONTAINMENT','parameters':{'argv':['sudo']}})
    bad=tmp_path/'bad.json';bad.write_text('{}')
    with pytest.raises(ValueError):ex.load_plan(bad,sim.executor_policy,sim.policy_bytes,sim.store)
    with pytest.raises(ValueError):ex.StaticSyntheticProvider(sim.state.model_copy(update={'synthetic':False}))
    class UncheckedProvider:
        def snapshot(self):return sim.state.model_copy(update={'synthetic':False})
    assert plan(sim,provider=UncheckedProvider())[1].state=='INVALID'


def test_cli_and_no_action_interfaces(sim,monkeypatch,capsys,tmp_path):
    import subprocess,os,socket,shutil,signal
    from evidence_first_soc.policy import DisabledExecutor
    def forbidden(*args,**kwargs):pytest.fail('OS/external interface reached')
    monkeypatch.setattr(auth,'utcnow',lambda:NOW)
    for name in ['Popen','run','call','check_call','check_output']:monkeypatch.setattr(subprocess,name,forbidden)
    for name in ['system','kill','killpg','remove','unlink','rename','replace','rmdir','execve','posix_spawn']:
        monkeypatch.setattr(os,name,forbidden)
    for name in ['move','rmtree']:monkeypatch.setattr(shutil,name,forbidden)
    for name in ['raise_signal','pthread_kill','signal']:monkeypatch.setattr(signal,name,forbidden)
    for name in ['setuid','setgid','setresuid','setresgid']:monkeypatch.setattr(os,name,forbidden)
    monkeypatch.setattr(socket,'socket',forbidden);monkeypatch.setattr(DisabledExecutor,'execute',forbidden)
    policy=tmp_path/'auth-policy.json';policy.write_bytes(sim.policy_bytes)
    state=tmp_path/'synthetic-state.json';state.write_bytes(auth.encoded(sim.state))
    flags=['--policy',str(POLICY),'--authorization-policy',str(policy)]
    base=sim.args+['executor']
    assert main(base+['plan',sim.request.response_decision_id,'--authorization',sim.authorization.authorization_id,
        '--action','SIMULATE_CONTAINMENT','--state',str(state)]+flags)==0
    plan_path=Path(json.loads(capsys.readouterr().out)['plan']);pid=plan_path.parent.name
    assert main(base+['simulate',pid,'--state',str(state)]+flags)==0
    result=json.loads(capsys.readouterr().out);rid=result['result']['execution_receipt_id']
    for command in ['show','explain','verify','replay']:
        assert main(base+[command,result['receipt'] if command=='replay' else rid]+flags)==0
        replay=json.loads(capsys.readouterr().out);assert replay['currently_executable'] is False
    with pytest.raises(SystemExit):main(base+['execute',pid]+flags)
    capsys.readouterr()
    assert main(base+['show','../../escape']+flags)==1
    capsys.readouterr()


def test_legacy_review_compatibility_never_expands_scope(sim,bundle):
    # Generate a TEST-ONLY legacy review request using the pinned historical semantics.
    request=auth.request_body(bundle.request.response_decision_id,bundle.policy_bytes,bundle.store,
        NOW,NOW+timedelta(seconds=600),'03'*16,implementation_hash=auth.LEGACY_REVIEW_IMPLEMENTATION)
    root=bundle.store.root/'authorization/requests'/request.request_id
    root.mkdir()
    from evidence_first_soc.storage import Store
    for name,raw in [('request.json',auth.encoded(request)),('policy.json',bundle.policy_bytes),
                     ('response.json',Path(bundle.response['receipt']).read_bytes())]:Store.immutable_write(root/name,raw)
    legacy=SimpleNamespace(**dict(bundle.__dict__,request=request,request_path=root/'request.json'))
    receipt,decision=accepted(legacy)
    assert auth.verify_authorization(receipt,bundle.policy_bytes,bundle.store,clock=lambda:NOW).authorization_state=='AUTHORIZED'
    assert decision.verification_metadata['implementation_sha256']==auth.LEGACY_REVIEW_IMPLEMENTATION
    with pytest.raises(ValueError,match='legacy revision permits review only'):
        auth.request_body(sim.request.response_decision_id,sim.policy_bytes,sim.store,NOW,
            NOW+timedelta(seconds=300),'04'*16,implementation_hash=auth.LEGACY_REVIEW_IMPLEMENTATION)


@pytest.mark.parametrize('name,model',[('execution_action',ex.Action),('executor_policy',ex.ExecutorPolicy),
    ('execution_plan',ex.ExecutionPlan),('execution_receipt',ex.ExecutionReceipt),
    ('executor_preflight',ex.PreflightResult),('executor_synthetic_state',ex.SyntheticState)])
def test_schemas(name,model):
    root=Path(__file__).parents[2]
    assert json.loads((root/'schemas'/(name+'.schema.json')).read_bytes())==model.model_json_schema()
