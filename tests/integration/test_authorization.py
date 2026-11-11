"""Ephemeral TEST-ONLY Ed25519 keys in memory; inert synthetic endpoint evidence."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
pytest.importorskip('cryptography')
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from evidence_first_soc.cli import main
from evidence_first_soc.storage import Store
from evidence_first_soc.policy import authorization as auth
from test_response_policy import setup, evaluate, POLICY
from test_endpoint_routing import row

NOW = datetime(2026, 10, 7, 3, 0, tzinfo=timezone.utc)


@pytest.fixture
def bundle(tmp_path, capsys):
    args, output = setup(tmp_path, capsys)
    response = evaluate(args, output, capsys)
    key = Ed25519PrivateKey.generate()  # TEST-ONLY; never serialized
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    policy = dict(schema_version='development-authorization-policy/1.0.0', policy_id='development.review',
        version='1.0.0', development=True, trusted_approvers=[dict(approver_id='TEST-ONLY-reviewer', public_key_hex=public)],
        permitted_response_policy_ids=['development.fresh-openat.require-review'],
        permitted_action_classes=['REQUIRE_REVIEW'], allowed_scope=auth.SCOPE, maximum_lifetime_seconds=600)
    raw = (json.dumps(policy, indent=2)+'\n').encode()
    store = Store(args[1])
    request_path, request = auth.create_request(response['result']['response_decision_id'], raw, store,
        clock=lambda: NOW, nonce='01'*16)
    return SimpleNamespace(args=args, response=response, key=key, public=public, policy=policy,
        policy_bytes=raw, store=store, request=request, request_path=request_path)


def signed(bundle, decision='APPROVE', **updates):
    req = bundle.request
    value = dict(schema_version='signed-review-authorization/1.0.0', request_id=req.request_id,
        request_sha256=auth.sha(bundle.request_path.read_bytes()),response_decision_id=req.response_decision_id,
        response_decision_sha256=req.response_decision_sha256,authorization_policy_sha256=req.authorization_policy_sha256,
        approver_id='TEST-ONLY-reviewer',public_key_sha256=auth.sha(bytes.fromhex(bundle.public)),
        authentication_method='ED25519',decision=decision,approval_scope=auth.SCOPE,
        proposed_action_class='REQUIRE_REVIEW',issued_at=NOW,expires_at=NOW+timedelta(seconds=300))
    value.update(updates)
    payload = auth.SignedAuthorization.model_validate(value)
    signature = bundle.key.sign(auth.signing_bytes(payload)).hex()
    return payload, signature


def accepted(bundle, decision='APPROVE'):
    payload, sig = signed(bundle, decision)
    return auth.accept_signed(bundle.request_path, payload, sig, bundle.policy_bytes, bundle.store, clock=lambda: NOW)


def verify(bundle, receipt, at=NOW, historical=None):
    return auth.verify_authorization(receipt,bundle.policy_bytes,bundle.store,clock=lambda: at,historical_at=historical)


def test_canonical_signature_and_identity(bundle):
    payload, sig = signed(bundle)
    value = payload.model_dump(mode='json')
    reversed_value = dict(reversed(list(value.items())))
    assert auth.signing_bytes(value) == auth.signing_bytes(reversed_value)
    assert auth.signing_bytes(value).startswith(auth.DOMAIN)
    path, first = accepted(bundle)
    assert verify(bundle,path).authorization_state == 'AUTHORIZED'
    before = path.read_bytes()
    _, repeated = auth.accept_signed(bundle.request_path,payload,sig,bundle.policy_bytes,bundle.store,
        clock=lambda:NOW+timedelta(seconds=1))
    assert repeated == first and path.read_bytes() == before
    _, req = auth.create_request(bundle.request.response_decision_id,bundle.policy_bytes,bundle.store,
        clock=lambda:NOW,nonce='01'*16)
    assert req == bundle.request
    _, distinct = auth.create_request(bundle.request.response_decision_id,bundle.policy_bytes,bundle.store,
        clock=lambda:NOW,nonce='02'*16)
    assert distinct.request_id != req.request_id
    with pytest.raises(TypeError): bool(verify(bundle,path))


def test_deny_and_later_approval_are_separate(bundle):
    denial_path, denied = accepted(bundle,'DENY')
    before = denial_path.read_bytes()
    assert verify(bundle,denial_path).authorization_state == 'DENIED'
    approval_path, approved = accepted(bundle)
    assert approved.authorization_id != denied.authorization_id
    assert denial_path.read_bytes() == before
    assert verify(bundle,approval_path).enforcement_state == 'NOT_EXECUTED'


def test_time_boundaries_and_historical_replay(bundle):
    path, decision = accepted(bundle)
    assert verify(bundle,path,at=NOW-timedelta(microseconds=1)).authorization_state == 'INVALID'
    assert verify(bundle,path,at=NOW+timedelta(seconds=299)).authorization_state == 'AUTHORIZED'
    assert verify(bundle,path,at=NOW+timedelta(seconds=300)).authorization_state == 'EXPIRED'
    result=verify(bundle,path,at=NOW+timedelta(seconds=900),historical=NOW)
    assert result.authorization_state == 'AUTHORIZED' and result.mode == 'HISTORICAL'
    assert verify(bundle,path,at=NOW+timedelta(seconds=900)).mode == 'CURRENT'
    assert verify(bundle,path,at=NOW+timedelta(seconds=900),historical=NOW+timedelta(seconds=300)).authorization_state == 'EXPIRED'
    payload,sig=signed(bundle)
    with pytest.raises(ValueError,match='EXPIRED'):
        auth.accept_signed(bundle.request_path,payload,sig,bundle.policy_bytes,bundle.store,clock=lambda:NOW+timedelta(seconds=300))


@pytest.mark.parametrize('updates', [
    {'expires_at':NOW}, {'expires_at':NOW-timedelta(seconds=1)},
    {'expires_at':NOW+timedelta(seconds=601)}, {'issued_at':NOW-timedelta(seconds=1)},
    {'expires_at':datetime(2200,1,1,tzinfo=timezone.utc)},
    {'response_decision_id':'response_decision_'+'00'*32}, {'response_decision_sha256':'00'*32},
    {'request_sha256':'00'*32}, {'authorization_policy_sha256':'00'*32},
    {'approver_id':'unknown'}, {'public_key_sha256':'00'*32},
])
def test_signed_bindings_and_time_rejected(bundle,updates):
    payload,sig=signed(bundle,**updates)
    with pytest.raises(ValueError):
        auth.accept_signed(bundle.request_path,payload,sig,bundle.policy_bytes,bundle.store,clock=lambda:NOW)


def test_untrusted_key_and_signature_tamper(bundle):
    payload,sig=signed(bundle)
    foreign=Ed25519PrivateKey.generate()
    for signature in [foreign.sign(auth.signing_bytes(payload)).hex(),'00'*64,'bad']:
        with pytest.raises(ValueError):
            auth.accept_signed(bundle.request_path,payload,signature,bundle.policy_bytes,bundle.store,clock=lambda:NOW)


@pytest.mark.parametrize('target', ['response','response-format','policy','trusted-policy','request-candidate',
    'request-case','request-scope','request-action','signature','signed','receipt-state','receipt-time','receipt-format','source'])
def test_tamper_returns_invalid(bundle,target):
    receipt,_=accepted(bundle)
    if target in ('response','response-format'):
        path=Path(bundle.response['receipt']); value=json.loads(path.read_bytes())
        if target=='response': value['candidate_id']='candidate_'+'00'*32
        raw=json.dumps(value).encode()
    elif target=='source':
        path=next((bundle.store.root/'endpoint').glob('*/source.jsonl'));raw=b'{}\n'
    elif target=='policy':
        path=receipt.parent/'policy.json';raw=path.read_bytes()+b' '
    elif target=='trusted-policy':
        result=auth.verify_authorization(receipt,bundle.policy_bytes+b' ',bundle.store,clock=lambda:NOW)
        assert result.authorization_state=='INVALID';return
    elif target.startswith('request-'):
        path=bundle.request_path;value=json.loads(path.read_bytes())
        key={'request-candidate':'candidate_id','request-case':'case_id','request-scope':'requested_scope',
             'request-action':'proposed_action_class'}[target]
        value[key]='altered';raw=json.dumps(value).encode()
    elif target=='signature':
        path=receipt.parent/'signature.hex';raw=b'00'*64+b'\n'
    elif target=='signed':
        path=receipt.parent/'signed.json';raw=path.read_bytes()+b' '
    else:
        path=receipt;value=json.loads(path.read_bytes())
        if target=='receipt-state':value['authorization_state']='DENIED'
        if target=='receipt-time':value['verified_at']=(NOW+timedelta(seconds=1)).isoformat()
        raw=json.dumps(value).encode() if target=='receipt-format' else auth.encoded(value)
    path.chmod(0o600);path.write_bytes(raw)
    assert verify(bundle,receipt).authorization_state=='INVALID'


def test_policy_and_artifact_parse_constraints(bundle):
    for updates in [dict(maximum_lifetime_seconds=0),dict(maximum_lifetime_seconds=3601),
        dict(permitted_response_policy_ids=['*']),dict(allowed_scope='execute'),
        dict(permitted_action_classes=['NO_ACTION']),dict(trusted_approvers=[]),dict(development=False)]:
        with pytest.raises(ValueError):auth.policy_from(json.dumps(dict(bundle.policy,**updates)).encode())
    for updates in [dict(approval_scope='shell'),dict(proposed_action_class='kill'),dict(issued_at=NOW.replace(tzinfo=None))]:
        with pytest.raises(ValueError):signed(bundle,**updates)
    path=bundle.store.root/'malformed.json';path.write_text('{}')
    assert verify(bundle,path).authorization_state=='INVALID'
    with pytest.raises(ValueError):
        auth.create_request(bundle.request.response_decision_id,bundle.policy_bytes,bundle.store,
            clock=lambda:NOW,lifetime_seconds=601)


def test_invalid_clock_and_missing_crypto_fail_closed(bundle,monkeypatch):
    receipt,_=accepted(bundle)
    for clock in [lambda:NOW.replace(tzinfo=None),lambda:datetime(2200,1,1,tzinfo=timezone.utc)]:
        result=auth.verify_authorization(receipt,bundle.policy_bytes,bundle.store,clock=clock)
        assert result.authorization_state=='INVALID' and result.evaluated_at is None
    import builtins
    original_import=builtins.__import__
    def unavailable(name,*args,**kwargs):
        if name.startswith('cryptography'):raise ImportError('TEST simulated missing dependency')
        return original_import(name,*args,**kwargs)
    monkeypatch.setattr(builtins,'__import__',unavailable)
    assert verify(bundle,receipt).authorization_state=='INVALID'


@pytest.mark.parametrize('rows,updates', [([row(path='/other')],None),([row()],{'source_profile':'unsupported'})])
def test_nonproposals_cannot_be_authorized(tmp_path,capsys,bundle,rows,updates):
    (tmp_path/'different').mkdir()
    args,output=setup(tmp_path/'different',capsys,rows,updates)
    response=evaluate(args,output,capsys)
    with pytest.raises(ValueError,match='NOT_APPLICABLE'):
        auth.create_request(response['result']['response_decision_id'],bundle.policy_bytes,Store(args[1]),clock=lambda:NOW)


def test_cli_and_no_action_interfaces(bundle,capsys,monkeypatch,tmp_path):
    monkeypatch.setattr(auth,'utcnow',lambda:NOW)
    import subprocess,os,socket
    from evidence_first_soc.policy import DisabledExecutor
    def forbidden(*args,**kwargs):pytest.fail('action or external interface invoked')
    for name in ['Popen','run','call','check_call','check_output']:monkeypatch.setattr(subprocess,name,forbidden)
    for name in ['system','kill','killpg','execve','posix_spawn']:monkeypatch.setattr(os,name,forbidden)
    monkeypatch.setattr(socket,'socket',forbidden);monkeypatch.setattr(DisabledExecutor,'execute',forbidden)
    policy_path=tmp_path/'trusted-policy.json';policy_path.write_bytes(bundle.policy_bytes)
    args=bundle.args+['authorization']
    assert main(args+['request',bundle.request.response_decision_id,'--policy',str(policy_path),'--nonce','01'*16])==0
    assert json.loads(capsys.readouterr().out)['result']['request_id']==bundle.request.request_id
    for verb in ['approve','deny']:
        payload,sig=signed(bundle,'APPROVE' if verb=='approve' else 'DENY')
        signed_path=tmp_path/(verb+'.json');signed_path.write_bytes(auth.encoded(payload))
        sigpath=tmp_path/(verb+'.sig');sigpath.write_text(sig+'\n')
        assert main(args+[verb,str(bundle.request_path),'--policy',str(policy_path),
            '--signed-payload',str(signed_path),'--signature',str(sigpath)])==0
        result=json.loads(capsys.readouterr().out);aid=result['result']['authorization_id']
        for name in ['show','explain','verify','replay']:
            value=result['receipt'] if name=='replay' else aid
            assert main(args+[name,value,'--policy',str(policy_path)])==0
            verification=json.loads(capsys.readouterr().out)['verification']
            assert verification['authorization_state']==('AUTHORIZED' if verb=='approve' else 'DENIED')
    assert main(args+['verify','../../escape','--policy',str(policy_path)])==1
    capsys.readouterr()


@pytest.mark.parametrize('name,model', [('authorization_policy',auth.AuthorizationPolicy),
    ('authorization_request',auth.AuthorizationRequest),('authorization_decision',auth.AuthorizationDecision),
    ('signed_authorization',auth.SignedAuthorization),('authorization_verification',auth.VerificationResult)])
def test_schemas(name,model):
    root=Path(__file__).parents[2]
    assert json.loads((root/'schemas'/(name+'.schema.json')).read_bytes())==model.model_json_schema()
