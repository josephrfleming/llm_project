"""Offline development routing: temporary synthetic JSONL only; no collectors/helpers."""
import json
from pathlib import Path
import pytest
from evidence_first_soc.cli import main
from evidence_first_soc.endpoint_v1.adapter import Observation, trace_raw
from evidence_first_soc.endpoint_v1.routing import EndpointCandidate, EndpointCase
from test_endpoint_cli import record, ingest

RULE = Path(__file__).parents[1] / 'fixtures/endpoint-routing/watchlist.json'
WATCH = '/lab/efs-demo/protected.txt'

def row(rv=3, path=WATCH, **updates):
    r = record(rv, **updates)
    r['args'][1]['value'] = path
    return r

def routed(tmp_path, capsys, rows, policy=None):
    args, manifest, source = ingest(tmp_path, capsys, rows)
    rule = tmp_path / 'rule.json'
    rule.write_text(json.dumps(policy or json.loads(RULE.read_bytes())))
    assert main(args + ['route', str(manifest), '--rules', str(rule)]) == 0
    output = json.loads(capsys.readouterr().out)
    return args, manifest, output

@pytest.mark.parametrize('r,state,decision,verdict', [
    (row(0), 'MATCH', 'INVESTIGATE', 'SUPPORTED'),
    (row(-13), 'MATCH', 'INVESTIGATE', 'REFUTED'),
    (row(4, '/other'), 'NO_MATCH', 'RETAIN', 'SUPPORTED'),
    (row(-2, '/other'), 'NO_MATCH', 'RETAIN', 'REFUTED'),
    (row(None), 'MATCH', 'INVESTIGATE', 'INSUFFICIENT'),
    (row(False), 'MATCH', 'INVESTIGATE', 'INSUFFICIENT'),
    (row('3'), 'MATCH', 'INVESTIGATE', 'INSUFFICIENT'),
    (row(3, 'protected.txt'), 'INDETERMINATE_MISSING_FIELD', 'INSUFFICIENT_EVIDENCE', 'SUPPORTED'),
    (row(3, hostProcessId='123'), 'MALFORMED_INPUT', 'INSUFFICIENT_EVIDENCE', 'INSUFFICIENT'),
    (row(3, processEntityId=None), 'MALFORMED_INPUT', 'INSUFFICIENT_EVIDENCE', 'INSUFFICIENT'),
    (row(3, eventName='future_event'), 'UNSUPPORTED_RULE', 'INSUFFICIENT_EVIDENCE', 'INSUFFICIENT'),
])
def test_semantics(tmp_path, capsys, r, state, decision, verdict):
    args, manifest, output = routed(tmp_path, capsys, [r])
    run = output['result']; c = EndpointCandidate.model_validate(run['candidates'][0])
    assert c.rule_evaluations[0].state == state
    assert c.routing_decision == decision and c.outcome_claim['status'] == verdict
    assert not run['response_actions']
    assert len(run['cases']) == (decision == 'INVESTIGATE')
    for case in run['cases']:
        EndpointCase.model_validate(case)
    assert json.loads(trace_raw(c.observed_operation, manifest.parent)) == r
    for command in ('show', 'explain'):
        assert main(args[:-1] + ['candidate', command, c.candidate_id]) == 0
        shown = json.loads(capsys.readouterr().out)
        assert shown['outcome_claim'] == c.outcome_claim
        assert shown['provenance'][0]['byte_offset'] == c.provenance[0].byte_offset
    assert main(args + ['replay', output['manifest']]) == 0
    assert json.loads(capsys.readouterr().out)['result'] == run


def test_missing_return_arguments_duplicates_policy_and_occurrences(tmp_path, capsys):
    r = row(); r.pop('returnValue')
    bad = row(); bad['args'][2]['value'] = 'O_RDONLY'
    args, manifest, output = routed(tmp_path, capsys, [r, r, bad])
    candidates = output['result']['candidates']
    assert len({c['candidate_id'] for c in candidates}) == 3
    assert sum(c['routing_decision'] == 'INVESTIGATE' for c in candidates) == 2
    assert {c['provenance'][0]['byte_offset'] for c in candidates} == {o['raw']['byte_offset'] for o in output['result']['input']['observations']}
    assert main(args + ['route', str(manifest), '--rules', str(tmp_path / 'rule.json')]) == 0
    assert json.loads(capsys.readouterr().out) == output
    policy = json.loads(RULE.read_bytes()); policy['watchlisted_pathnames'] = ['/different']
    (tmp_path / 'rule.json').write_text(json.dumps(policy))
    assert main(args + ['route', str(manifest), '--rules', str(tmp_path / 'rule.json')]) == 0
    assert all(c['routing_decision'] != 'INVESTIGATE' for c in json.loads(capsys.readouterr().out)['result']['candidates'])

@pytest.mark.parametrize('profile,operation', [('sysmon', 'openat'), ('tracee-v0.24.1-openat-numeric', 'read')])
def test_unsupported_policy(tmp_path, capsys, profile, operation):
    policy = json.loads(RULE.read_bytes()); policy.update(source_profile=profile, operation=operation)
    _, _, output = routed(tmp_path, capsys, [row()], policy)
    assert output['result']['candidates'][0]['rule_evaluations'][0]['state'] == 'UNSUPPORTED_RULE'
    assert not output['result']['alerts']

@pytest.mark.parametrize('target', ['source', 'rule', 'scope', 'locator', 'outcome', 'decision', 'case'])
def test_tampering(tmp_path, capsys, target):
    args, manifest, output = routed(tmp_path, capsys, [row()])
    path = Path(output['manifest'])
    if target == 'source':
        path = manifest.parent / 'source.jsonl'; data = b'{}\n'
    elif target == 'rule':
        path = manifest.parent / (output['result']['bundle_id'] + '.rule.json'); data = path.read_bytes() + b' '
    else:
        value = json.loads(path.read_bytes())
        if target == 'scope': value['input']['scope']['host'] = 'Arch'
        elif target == 'locator': value['candidates'][0]['provenance'][0]['byte_offset'] += 1
        elif target == 'outcome': value['candidates'][0]['outcome_claim']['status'] = 'REFUTED'
        elif target == 'case': value['cases'][0]['observations'] = []
        else: value['candidates'][0]['routing_decision'] = 'RETAIN'
        data = json.dumps(value).encode()
    path.chmod(0o600); path.write_bytes(data)
    assert main(args + ['replay', output['manifest']]) == 1
    capsys.readouterr()
    assert main(args[:-1] + ['candidate', 'explain', output['result']['candidates'][0]['candidate_id']]) == 1


def test_case_file_tamper_and_schema(tmp_path, capsys):
    args, manifest, output = routed(tmp_path, capsys, [row()])
    case = output['result']['cases'][0]
    path = manifest.parent / (case['case_id'] + '.json')
    path.chmod(0o600); path.write_text('{}')
    assert main(args + ['replay', output['manifest']]) == 1
    assert 'case replay mismatch' in capsys.readouterr().err
    root = Path(__file__).parents[2]
    from evidence_first_soc.endpoint_v1.routing import Policy
    for name, model in [('endpoint_candidate', EndpointCandidate), ('endpoint_case', EndpointCase), ('endpoint_path_policy', Policy)]:
        assert json.loads((root / 'schemas' / (name + '.schema.json')).read_bytes()) == model.model_json_schema()

@pytest.mark.parametrize('defect', ['missing_argument', 'duplicate_argument', 'identity_collision', 'collector_finding'])
def test_request_applicability_defects(tmp_path, capsys, defect):
    r = row()
    if defect == 'missing_argument': r['args'].pop(); r['argsNum'] = 3
    if defect == 'duplicate_argument': r['args'].append(r['args'][0]); r['argsNum'] = 5
    if defect == 'collector_finding': r['metadata'] = {'signature': 'synthetic'}
    rows = [r]
    if defect == 'identity_collision': rows.append(row(threadStartTime=1699999998000000000))
    _, _, output = routed(tmp_path, capsys, rows)
    assert not output['result']['alerts']
    assert all(c['rule_evaluations'][0]['state'] in ('MALFORMED_INPUT', 'UNSUPPORTED_RULE') for c in output['result']['candidates'])


def test_sigma_and_malformed_policy_rejected(tmp_path, capsys):
    args, manifest, _ = ingest(tmp_path, capsys, [row()])
    policy = tmp_path / 'bad.json'
    for raw in ('{"logsource":{"category":"process_creation"},"detection":{}}',
                '{"schema_version":"endpoint-path-policy/1.0.0","schema_version":"other"}',
                '{"python":"raise Exception()"}'):
        policy.write_text(raw)
        assert main(args + ['route', str(manifest), '--rules', str(policy)]) == 1
        assert capsys.readouterr().err
    assert not list(manifest.parent.glob('endpoint_route_*.json'))
