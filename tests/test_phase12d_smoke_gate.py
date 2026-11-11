"""Offline tests only: never launch the human helper, sudo, services or traffic."""
import json
from pathlib import Path

import pytest

from evidence_first_soc.smoke_gate.protocol import *
from evidence_first_soc.campaign_execution.audit import attribute, trace_bindings
from evidence_first_soc.zeek_native.layer import Scope, read_records
from evidence_first_soc.campaign_preflight.protocol import classify

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'experiments/phase12d/source_visibility_smoke_gate_v1'


def test_manual_permission_zero_packets_pass():
    assert permission_pass(opened=True, processing=True, clean=True, exit_status=0, packets=0) == 'PASS'
    assert permission_pass(opened=True, processing=True, clean=False, exit_status=0, packets=0) == 'FAIL'
    assert permission_pass(opened=False, processing=True, clean=True, exit_status=0, packets=10) == 'FAIL'
    assert permission_pass(opened=True, processing=True, clean=True, exit_status=124, packets=0) == 'FAIL'


def test_permission_excluded_and_historical_results_preserved():
    result = json.loads((OUT / 'permission_preflight_result.json').read_text())
    assert result['LOOPBACK_CAPTURE_PERMISSION'] == 'PASS'
    assert result['PERMISSION_PREFLIGHT_CAPTURE_SESSIONS'] == 1
    assert result['CAMPAIGN_TRIALS_EXECUTED'] == result['smoke_actions_executed'] == 0
    assert result['evidence_class'] == 'PERMISSION_PREFLIGHT_INCIDENTAL_NOT_CAMPAIGN'
    assert result['terminal_observations_source'] == 'RESEARCHER_REPORTED'
    old = json.loads((ROOT / NEW / 'phase12b_failure_reference.json').read_text())
    for path, expected in old['files'].items():
        assert digest(ROOT / path) == expected


def test_protocol_hashes_and_capture_arguments():
    v = verify(ROOT)
    assert v['successor_campaign_sha256'] == SUCCESSOR_CAMPAIGN
    assert v['successor_capture_sha256'] == SUCCESSOR_CAPTURE
    argv = capture_argv(ROOT)
    assert argv[:7] == ['/usr/bin/timeout', '--signal=INT', '--kill-after=30s', '600s',
                       '/usr/bin/sudo', '--', '/usr/bin/zeek']
    assert argv[7:] == [str(ROOT / a[5:]) if a.startswith('ROOT/') else a
                       for a in derive(ROOT)['original_primary_argv'][5:]]


def test_exact_ten_actions_exclusion_and_conditional_quic():
    rows = plan(ROOT)
    assert len(rows) == len({r['SMOKE_ACTION_ID'] for r in rows}) == 10
    assert [r['client_source_port'] for r in rows] == list(range(43001, 43011))
    assert [r['RULE_ID'] for r in rows] == ['601','601','602','602','603','603','604','604','606','606']
    assert all(r['CAMPAIGN_ELIGIBLE'] == 'CONDITIONAL' for r in rows if r['RULE_ID'] == '606')
    assert [r['planned_label'] for r in rows] == ['POSITIVE', 'NEGATIVE'] * 5
    for row in rows:
        cmd = client_argv(ROOT, '/tmp/synthetic-smoke', row)
        assert str(row['client_source_port']) in cmd
        if row['RULE_ID'] not in ('601', '602'):
            assert cmd[cmd.index('--noproxy')+1] == '*'
            assert cmd[cmd.index('--retry')+1] == '0'
    with pytest.raises(ValueError):
        client_argv(ROOT, '/tmp/synthetic', dict(rows[0], SMOKE_ACTION_ID='12B-601-POSITIVE-01'))


@pytest.mark.parametrize('rule', RULES)
def test_exact_required_fields_and_separate_predicates(rule):
    requirements = json.loads((ROOT / OLD / 'source_visibility_requirements.json').read_text())['rules']
    requirement = next(r for r in requirements if r['rule_id'].endswith(rule))
    expected = {'601': ['id.resp_p', 'proto'], '602': ['qtype_name', 'query'],
                '603': ['method', 'uri'], '604': ['established', 'server_name'], '606': ['server_name']}
    assert requirement['required_fields'] == expected[rule]
    fields = {f: False if f == 'established' else 'synthetic' for f in expected[rule]}
    args = dict(action_valid=True, sensor_ok=True, unambiguous=True, custody_valid=True)
    assert source_gate(requirement, [fields], **args) == 'PASS'
    result = classify({'action_label':'POSITIVE_CONDITION_PERFORMED'},
                      dict(source_present=True, required_source_fields_present=True, custody_valid=True,
                           unambiguous=True, predicate_results=['NO_MATCH']))
    assert result['evaluable'] and not result['concordant']
    for field in expected[rule]:
        incomplete = dict(fields)
        incomplete.pop(field)
        assert source_gate(requirement, [incomplete], **args) == 'FAIL_REQUIRED_FIELD_ABSENT'
    assert source_gate(requirement, [], **args) == 'FAIL_SOURCE_ABSENT'
    assert source_gate(requirement, [fields], **dict(args, action_valid=False)) == 'FAIL_ACTION_INVALID'
    assert source_gate(requirement, [fields], **dict(args, sensor_ok=False)) == 'FAIL_SENSOR_ERROR'
    assert source_gate(requirement, [fields], **dict(args, unambiguous=False)) == 'FAIL_ATTRIBUTION'


@pytest.mark.parametrize('rule', RULES)
def test_all_five_and_absolute_primary_stop(rule):
    gates = {r: 'PASS' for r in RULES}
    passed = primary_decision(gates, executed=True, custody_valid=True)
    assert passed['ALL_FIVE_SOURCE_GATES_PASS'] == 'YES'
    assert not passed['primary_execution_authorized'] and passed['PRIMARY_CAMPAIGN_TRIALS_EXECUTED'] == 0
    gates[rule] = 'FAIL_SOURCE_ABSENT'
    failed = primary_decision(gates, executed=True, custody_valid=True)
    assert failed['next_direction'] == 'REFREEZE_CAMPAIGN_AFTER_SOURCE_VISIBILITY_FAILURE'
    pending = primary_decision({}, executed=False, custody_valid=False)
    assert pending['SOURCE_VISIBILITY_SMOKE_GATE'] == 'NOT_EXECUTED'
    assert pending['next_direction'] == 'COMPLETE_MANUAL_PHASE12D_SMOKE_EXECUTION'


def test_detector_independent_status():
    receipt = dict(exit_code=0, action_completed=True, journal_valid=True)
    assert action_label('POSITIVE', receipt) == 'POSITIVE_CONDITION_PERFORMED'
    with pytest.raises(ValueError):
        action_label('POSITIVE', dict(receipt, zeek_present=True))


@pytest.mark.parametrize('values', [(1,0,True), (0,1,True), (0,0,False), (None,None,False)])
def test_custody_fail_closed(values):
    with pytest.raises(ValueError):
        require_custody(*values)
    require_custody(0, 0, True)


def test_smoke_raw_byte_trace_and_permission_exclusion(tmp_path):
    path = tmp_path / 'conn.log'
    path.write_text(json.dumps(dict(ts=100, uid='synthetic', **{'id.orig_h':'127.0.0.1',
        'id.orig_p':43001, 'id.resp_h':'127.0.0.1', 'id.resp_p':65001, 'proto':'tcp'})) + '\n')
    observations = list(read_records(path, Scope(sensor='synthetic', capture='smoke')))
    trial = dict(start_epoch=100, end_epoch=101, capture_session_id='smoke', family='conn',
                 owned_source='127.0.0.1', owned_destination='127.0.0.1', client_source_port=43001)
    bound = attribute(trial, observations)
    assert len(trace_bindings(bound, tmp_path)) == 1
    assert attribute(dict(trial, capture_session_id='permission-preflight'), observations) == []
    path.write_text('{}\n')
    with pytest.raises(ValueError):
        trace_bindings(bound, tmp_path)


def test_handoff_no_results_or_primary_session():
    manifest = json.loads((OUT / 'smoke_session_manifest.json').read_text())
    assert manifest['capture_started'] is False
    assert manifest['session_id'].endswith('-smoke')
    session = ROOT / manifest['session_relative_path']
    if session.exists():
        audit = json.loads((ROOT / 'experiments/phase12d_r1/privilege_handoff_repair_v1/aborted_session_result.json').read_text())
        assert audit['session_id'] == manifest['session_id']
        assert audit['PHASE12D_SMOKE_EXECUTION'] == 'ABORTED_CAPTURE_PRIVILEGE_HANDOFF_FAILURE'
        assert audit['SMOKE_ACTIONS_EXECUTED'] == 0
        assert audit['SOURCE_VISIBILITY_SMOKE_GATE'] == 'NOT_EVALUATED'
    for name in ('smoke_execution_results.json', 'smoke_rule_results.json', 'smoke_traceability_results.json'):
        assert not (OUT / name).exists()
