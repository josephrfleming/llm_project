"""Offline only: block sockets, and mock every provider transport invocation."""
import json
from copy import deepcopy
from datetime import datetime, timezone
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
from unittest.mock import Mock

import pytest
from evidence_first_soc.local_pilot import preflight as p, transport as t
from evidence_first_soc.model_eval.packet import canonical, Packet, baseline, digest


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    import socket
    def blocked(*a, **kw):
        raise AssertionError('model/network calls prohibited')
    monkeypatch.setattr(socket.socket, 'connect', blocked)
    monkeypatch.setattr(socket, 'create_connection', blocked)
    monkeypatch.delenv('MISTRAL_API_KEY', raising=False)


@pytest.fixture(scope='module')
def prepared():
    artifacts, cases, attempts, historical = p.prepare_artifacts()
    return artifacts, p.manifest(artifacts, cases, attempts, historical)


def test_rebuild_freeze_and_historical(prepared):
    artifacts, m = prepared
    a2, c2, t2, h2 = p.prepare_artifacts()
    assert artifacts == a2
    assert canonical(m) == canonical(p.manifest(a2, c2, t2, h2))
    assert len(m['cases']) == 6 and len(m['attempts']) == 12
    assert all(c['split'] == 'evaluation' and c['queried'] is False for c in m['cases'])
    if (p.OUT/'manifest.json').exists():
        assert (p.OUT/'manifest.json').read_bytes() == canonical(m)
        assert (p.OUT/'manifest.sha256').read_text().strip() == digest(m)
        for name, body in artifacts.items():
            assert (p.OUT/name).read_bytes() == body


def test_baseline_and_exact_comparator(prepared):
    artifacts, m = prepared
    for case in m['cases']:
        packet = Packet.model_validate_json(artifacts[case['packet_path']])
        base = artifacts[case['baseline_path']]
        assert base == canonical(baseline(packet))
        assert sha256(base).hexdigest() == case['baseline_sha256']
        raw = json.loads(artifacts[case['packet_path'].replace('packet.json', 'raw_oriented.json')])
        restored = deepcopy(raw['case_context'])
        for original, replacement in zip(packet.observed_events, restored['observed_events']):
            assert 'facts' not in replacement
            replacement['facts'] = original['facts']
        assert canonical(restored) == canonical(packet)
        assert {(d['event_id'],d['source_field']) for d in raw['raw_disclosures']} == {
            (d['event_id'],d['field']) for d in packet.disclosure_catalog}
        for condition in p.CONDITIONS:
            wire = artifacts[case['packet_path'].replace('packet.json', condition+'.request.json')]
            body = json.loads(wire)
            assert canonical(body) == wire
            assert body['model'] == 'ministral-8b-2512' and body['n'] == 1
            assert body['max_tokens'] == 2000 and body['temperature'] == 0
            assert body['tools'] == [] and body['tool_choice'] == 'none'
            assert body['response_format']['json_schema']['strict'] is True
            assert body['response_format']['json_schema']['schema'] == json.loads(Path('schemas/phase4_proposal.json').read_bytes())


def approval(m):
    return dict(MODEL=p.MODEL, PROVIDER=p.PROVIDER, ATTEMPT_CEILING=12,
                DOLLAR_CEILING_USD='1.00', MANIFEST_SHA256=digest(m), AUTHORIZED='YES')


def rate(m):
    return dict(manifest_sha256=digest(m), checked_date=datetime.now(timezone.utc).date().isoformat(),
                input_usd_per_million='0.15', output_usd_per_million='0.15',
                source='https://docs.mistral.ai/inference/pricing')


def test_fail_closed_authorization_and_input(prepared):
    _, m = prepared
    assert m['attempt_ceiling'] == 12 and m['dollar_ceiling_usd'] == '1.00'
    assert 12*t.PER_ATTEMPT_USD == Decimal(m['worst_case_spend_usd']) == Decimal('0.0252')
    with pytest.raises(PermissionError, match='NOT_YET_GRANTED'):
        t._verify_authorization(m, digest(m), {**approval(m), 'AUTHORIZED':'NO'}, rate(m))
    with pytest.raises(PermissionError, match='NOT_YET_GRANTED'):
        t._verify_authorization(m, digest(m), {**approval(m), 'MANIFEST_SHA256':'wrong'}, rate(m))
    with pytest.raises(PermissionError, match='pricing'):
        t._verify_authorization(m, digest(m), approval(m), {})
    with pytest.raises(PermissionError, match='BLOCKED_INPUT_CEILING'):
        t._verify_authorization(m, digest(m), approval(m), rate(m))
    for key, val in [('attempt_ceiling',13), ('dollar_ceiling_usd','1.01'), ('max_input_tokens',50000)]:
        changed = {**m,key:val}
        with pytest.raises(ValueError, match='budget'):
            t._verify_authorization(changed, digest(m), approval(m), rate(m))
    assert sum(x['exceeds_input_ceiling'] for x in m['tokenization']['attempts']) == 6
    assert m['tokenization']['total_input_bound_certified'] is False


def payload(packet, finish='stop', content=None, refusal=None):
    if content is None:
        content = canonical(dict(schema_version='phase4/1.0', analysis_id='mock',
            case_id=packet.case_id, snapshot_id=packet.snapshot_id, packet_sha256=digest(packet),
            proposed_claims=[], proposed_hypotheses=[], proposed_evidence_queries=[],
            uncertainty_statements=['Unknown intent'], abstain=True, abstain_reason='Insufficient evidence')).decode()
    return canonical(dict(model=p.MODEL, choices=[dict(finish_reason=finish,
        message=dict(content=content,refusal=refusal))],usage=dict(prompt_tokens=100,completion_tokens=20)))


@pytest.mark.parametrize('state',t.STATES)
def test_delivery_custody_mock_only(prepared, tmp_path, monkeypatch, state):
    artifacts, m = prepared
    attempt = m['attempts'][0]
    packet = Packet.model_validate_json(artifacts[m['cases'][0]['packet_path']])
    response = payload(packet)
    status = 200
    if state == 'SCHEMA_INVALID': response = payload(packet, content='{}')
    if state == 'REFUSAL': response = payload(packet, refusal='refused')
    if state == 'TRUNCATED': response = payload(packet, finish='length')
    if state == 'PROVIDER_ERROR': status, response = 429, b'{"error":"rate limit"}'
    exchange = Mock(return_value=(status,response))
    if state == 'TIMEOUT': exchange.side_effect = TimeoutError('not logged')
    if state == 'OTHER_TECHNICAL_FAILURE': exchange.side_effect = OSError('not logged')
    monkeypatch.setattr(t, '_exchange', exchange)
    body = artifacts[attempt['request_path']]
    record = t._deliver(tmp_path, attempt, body, packet, digest(m))
    assert record['delivery_state'] == state
    exchange.assert_called_once_with(body)
    assert (tmp_path/'request.bin').read_bytes() == body
    assert record['request_sha256'] == sha256(body).hexdigest()
    assert (tmp_path/'reservation.json').exists()
    if state not in ('TIMEOUT','OTHER_TECHNICAL_FAILURE'):
        assert (tmp_path/'response.bin').read_bytes() == response
        assert record['response_sha256'] == sha256(response).hexdigest()
    with pytest.raises(FileExistsError):
        t._deliver(tmp_path, attempt, body, packet, digest(m))
    assert exchange.call_count == 1


def test_http_exact_body_no_redirect_or_retry(monkeypatch):
    monkeypatch.setenv('MISTRAL_API_KEY', 'mock-secret-not-a-real-key')
    connection = Mock()
    connection.getresponse.return_value.status = 302
    connection.getresponse.return_value.read.return_value = b'redirect'
    constructor = Mock(return_value=connection)
    monkeypatch.setattr(t.http.client, 'HTTPSConnection', constructor)
    wire = b'{"exact":"bytes"}'
    assert t._exchange(wire) == (302,b'redirect')
    constructor.assert_called_once_with('api.mistral.ai', timeout=120)
    assert connection.request.call_count == 1
    assert connection.request.call_args.kwargs['body'] is wire
    connection.close.assert_called_once()


def test_secret_echo_never_written(prepared,tmp_path,monkeypatch):
    artifacts,m=prepared
    attempt=m['attempts'][0]
    packet=Packet.model_validate_json(artifacts[m['cases'][0]['packet_path']])
    key='mock-secret-echo-not-a-real-key'
    monkeypatch.setenv('MISTRAL_API_KEY',key)
    monkeypatch.setattr(t,'_exchange',Mock(return_value=(200,key.encode())))
    result=t._deliver(tmp_path,attempt,artifacts[attempt['request_path']],packet,digest(m))
    assert result['halt_run'] and not (tmp_path/'response.bin').exists()
    assert all(key.encode() not in f.read_bytes() for f in tmp_path.iterdir())


def test_immutable_writer(tmp_path):
    from evidence_first_soc.storage import Store, IntegrityError
    path=tmp_path/'manifest.json'
    Store.immutable_write(path,b'original')
    Store.immutable_write(path,b'original')
    with pytest.raises(IntegrityError): Store.immutable_write(path,b'changed')
    assert path.read_bytes()==b'original'


def test_twelve_reserved_slots_persist_across_calls(prepared,tmp_path,monkeypatch):
    """Synthetic feasible manifest, canned responses only; real v1 remains blocked."""
    artifacts, original = prepared
    m=deepcopy(original)
    m['tokenization']['all_attempts_fit']=True
    m['tokenization']['total_input_bound_certified']=True
    out=tmp_path/'frozen'
    out.mkdir()
    for name,body in artifacts.items():
        dest=out/name
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_bytes(body)
    (out/'manifest.json').write_bytes(canonical(m))
    (out/'manifest.sha256').write_text(digest(m)+'\n')
    monkeypatch.setattr(t,'OUT',out)
    monkeypatch.setattr(t,'ROOT',tmp_path)
    exchange=Mock(return_value=(200,b'{}'))
    monkeypatch.setattr(t,'_exchange',exchange)
    for attempt in m['attempts']:
        record=t.execute_attempt(attempt['attempt_id'],approval(m),rate(m))
        assert record['delivery_state']=='SCHEMA_INVALID'
    assert exchange.call_count==12
    with pytest.raises(PermissionError,match='ceiling'):
        t.execute_attempt('attempt-0001',approval(m),rate(m))
    with pytest.raises(ValueError,match='unassigned'):
        t.execute_attempt('attempt-0013',approval(m),rate(m))
    assert exchange.call_count==12
    records=list((tmp_path/'experiments/phase4b/live').rglob('reservation.json'))
    assert len(records)==12
    assert sum(Decimal(json.loads(f.read_bytes())['reserved_usd']) for f in records)==Decimal('0.0252')
