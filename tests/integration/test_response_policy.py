"""Offline synthetic artifacts only; no collection, models, or response actions."""
import ast
import json
from pathlib import Path

import pytest
from evidence_first_soc.cli import main
from evidence_first_soc.policy.response import ResponsePolicy, ResponseDecision
from test_endpoint_routing import routed, row, RULE

ROOT = Path(__file__).parents[2]
POLICY = ROOT / 'docs/development/response-policy.json'


def setup(tmp_path, capsys, rows=None, updates=None):
    routing_policy = json.loads(RULE.read_bytes())
    routing_policy['rule_id'] = 'development.fresh-openat-dev-001.exact-path'
    if updates:
        routing_policy.update(updates)
    args, _, output = routed(tmp_path, capsys, rows or [row()], routing_policy)
    return args[:-1], output


def evaluate(args, output, capsys, policy=POLICY, position=0):
    cid = output['result']['candidates'][position]['candidate_id']
    assert main(args + ['response', 'evaluate', cid, '--policy', str(policy)]) == 0
    return json.loads(capsys.readouterr().out)


@pytest.mark.parametrize('record,status,decision', [
    (row(3), 'MATCH', 'REQUIRE_REVIEW'),
    (row(-13), 'MATCH', 'REQUIRE_REVIEW'),
    (row(None), 'MATCH', 'REQUIRE_REVIEW'),
    (row(3, '/not-watched'), 'NO_MATCH', 'NO_ACTION'),
    (dict(row(3), args=[]), 'INSUFFICIENT_INPUT', None),
])
def test_decisions_and_outcome_independence(tmp_path, capsys, record, status, decision):
    args, output = setup(tmp_path, capsys, [record])
    response = evaluate(args, output, capsys)['result']
    assert response['applicability'] == status and response['decision'] == decision
    assert response['authorization_state'] == 'NOT_AUTHORIZED'
    assert response['enforcement_state'] == 'NOT_EXECUTED'
    assert response['provenance'] and response['claim_references']
    assert bool(response['case_id']) == (decision == 'REQUIRE_REVIEW')


@pytest.mark.parametrize('updates', [
    {'rule_id': 'development.other'}, {'source_profile': 'sysmon'}, {'operation': 'read'},
])
def test_not_applicable(tmp_path, capsys, updates):
    args, output = setup(tmp_path, capsys, updates=updates)
    result = evaluate(args, output, capsys)['result']
    assert result['applicability'] == 'NOT_APPLICABLE' and result['decision'] is None


def test_unsupported_observation_not_applicable(tmp_path, capsys):
    args, output = setup(tmp_path, capsys, [row(eventName='future_event')])
    result = evaluate(args, output, capsys)['result']
    assert result['applicability'] == 'NOT_APPLICABLE' and result['decision'] is None


def test_identity_replay_explanation_and_changed_policy(tmp_path, capsys):
    args, output = setup(tmp_path, capsys, [row(), row(timestamp=1700000000000000001)])
    first = evaluate(args, output, capsys)
    assert first == evaluate(args, output, capsys)
    second = evaluate(args, output, capsys, position=1)
    assert first['result']['response_decision_id'] != second['result']['response_decision_id']
    for name, value in [('replay', first['receipt']), ('show', first['result']['response_decision_id']),
                        ('explain', first['result']['response_decision_id'])]:
        assert main(args + ['response', name, value]) == 0
        assert json.loads(capsys.readouterr().out) == first
    assert first['result']['rationale'] and first['result']['routing_snapshot']['routing_sha256']
    policy = tmp_path / 'changed-policy.json'
    policy.write_bytes(POLICY.read_bytes() + b'\n')
    changed = evaluate(args, output, capsys, policy)
    assert changed['result']['response_policy_snapshot_id'] != first['result']['response_policy_snapshot_id']
    assert changed['result']['response_decision_id'] != first['result']['response_decision_id']
    value = json.loads(POLICY.read_bytes()); value['version'] = '1.0.1'
    policy.write_text(json.dumps(value))
    newer = evaluate(args, output, capsys, policy)
    assert newer['result']['response_decision_id'] != changed['result']['response_decision_id']
    assert main(args + ['response', 'replay', first['receipt']]) == 0
    assert json.loads(capsys.readouterr().out) == first


@pytest.mark.parametrize('target', ['candidate', 'provenance', 'source', 'case', 'policy', 'receipt', 'input', 'index'])
def test_tamper_fails_closed(tmp_path, capsys, target):
    args, output = setup(tmp_path, capsys)
    first = evaluate(args, output, capsys)
    route = Path(output['manifest'])
    receipt = Path(first['receipt'])
    if target in ('candidate', 'provenance'):
        path = route; value = json.loads(path.read_bytes())
        if target == 'candidate': value['candidates'][0]['routing_decision'] = 'RETAIN'
        else: value['candidates'][0]['provenance'] = []
        raw = json.dumps(value).encode()
    elif target == 'source':
        path = route.parent / 'source.jsonl'; raw = b'{}\n'
    elif target == 'case':
        path = route.parent / (output['result']['cases'][0]['case_id'] + '.json'); raw = b'{}'
    elif target == 'policy':
        path = receipt.parent / 'policy.json'; raw = path.read_bytes() + b' '
    elif target == 'receipt':
        path = receipt; value = json.loads(path.read_bytes()); value['decision'] = 'NO_ACTION'
        raw = json.dumps(value).encode()
    elif target == 'input':
        path = receipt.parent / 'input.json'; raw = b'{}'
    else:
        path = Path(args[1]) / 'candidates' / (first['result']['candidate_id'] + '.json')
        raw = b'{}'
    path.chmod(0o600); path.write_bytes(raw)
    assert main(args + ['response', 'replay', first['receipt']]) == 1
    assert capsys.readouterr().err
    if target in ('candidate', 'provenance', 'source', 'case', 'index'):
        assert main(args + ['response', 'evaluate', first['result']['candidate_id'], '--policy', str(POLICY)]) == 1
        assert 'RESPONSE_INPUT_INVALID' in capsys.readouterr().err


def test_malformed_policy_and_ids_rejected(tmp_path, capsys):
    args, output = setup(tmp_path, capsys)
    policy = tmp_path / 'bad.json'
    for content in ('{}', '{"command":"sudo something"}',
                    '{"version":"1","version":"2"}'):
        policy.write_text(content)
        cid = output['result']['candidates'][0]['candidate_id']
        assert main(args + ['response', 'evaluate', cid, '--policy', str(policy)]) == 1
        assert capsys.readouterr().err
    assert not (Path(args[1]) / 'response').exists()
    assert main(args + ['response', 'show', '../../escape']) == 1
    capsys.readouterr()


def test_historical_candidate_not_applicable(tmp_path, capsys):
    args = ['--data-dir', str(tmp_path / 'historical-store')]
    assert main(args + ['normalize', str(ROOT / 'tests/fixtures/routing/sysmon.jsonl'),
                        '--source', 'sysmon', '--sensor', 'synthetic']) == 0
    capsys.readouterr()
    assert main(args + ['route', str(tmp_path / 'historical-store/normalized')]) == 0
    cid = json.loads(capsys.readouterr().out)['candidate_ids'][0]
    assert main(args + ['response', 'evaluate', cid, '--policy', str(POLICY)]) == 0
    result = json.loads(capsys.readouterr().out)['result']
    assert result['applicability'] == 'NOT_APPLICABLE' and result['decision'] is None


def test_no_action_interfaces_called(tmp_path, capsys, monkeypatch):
    args, output = setup(tmp_path, capsys)
    def forbidden(*a, **k):
        pytest.fail('An enforcement or external interface was invoked')
    import subprocess
    import os
    import socket
    from evidence_first_soc.policy import DisabledExecutor
    for name in ('Popen', 'run', 'call', 'check_call', 'check_output'):
        monkeypatch.setattr(subprocess, name, forbidden)
    for name in ('system', 'kill', 'killpg', 'execve', 'posix_spawn'):
        monkeypatch.setattr(os, name, forbidden)
    monkeypatch.setattr(socket, 'socket', forbidden)
    monkeypatch.setattr(DisabledExecutor, 'execute', forbidden)
    result = evaluate(args, output, capsys)
    for name, value in [('replay', result['receipt']), ('show', result['result']['response_decision_id']),
                        ('explain', result['result']['response_decision_id'])]:
        assert main(args + ['response', name, value]) == 0
        capsys.readouterr()
    tree = ast.parse((ROOT / 'src/evidence_first_soc/policy/response.py').read_text())
    assert not any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                   and n.func.id in ('eval', 'exec') for n in ast.walk(tree))


@pytest.mark.parametrize('name,model', [('response_policy', ResponsePolicy), ('response_decision', ResponseDecision)])
def test_schemas(name, model):
    assert json.loads((ROOT / 'schemas' / (name + '.schema.json')).read_bytes()) == model.model_json_schema()
