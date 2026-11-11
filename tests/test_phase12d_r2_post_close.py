"""Offline custody preparation checks; never invoke the privileged helper."""
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'experiments/phase12d_r2/post_close_source_visibility_result_v1'


def helper():
    spec = importlib.util.spec_from_file_location('human_custody', ROOT / 'scripts/phase12d_r2/human_custody.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_custody_inventory_rejects_symlink(tmp_path):
    h = helper()
    h.ROOT = tmp_path
    source = tmp_path / 'source'
    source.write_bytes(b'unchanged\n')
    link = tmp_path / 'link'
    link.symlink_to(source)
    with pytest.raises(ValueError, match='Symlink'):
        h.inventory(link)
    assert h.inventory(source)['bytes'] == 10


def analysis():
    spec = importlib.util.spec_from_file_location('post_close', ROOT / 'scripts/phase12d_r2/prepare_post_close.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_historical_assessment_and_executed_helper_preserved():
    import hashlib
    h = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
    baseline = json.loads((OUT / 'starting_state.json').read_text())
    assert baseline['adopted_untracked_not_in_starting_HEAD'] is True
    for path, expected in baseline['starting_hashes'].items():
        original = Path(path)
        if original.parent == OUT.relative_to(ROOT):
            assert h(OUT / 'historical_custody_blocked' / original.name) == expected
        elif original.name == 'human_custody.py':
            assert h(ROOT / path) == expected
        else:
            assert h(OUT / 'historical_custody_blocked' / (original.name + '.txt')) == expected
    old = json.loads((OUT / 'historical_custody_blocked/result.json').read_text())
    assert old['completion_status'] == 'STOPPED_FOR_HUMAN_CUSTODY_SOURCE_ANALYSIS_PENDING'
    for path, expected in baseline['tracked_baseline'].items():
        assert h(ROOT / path) == expected


def test_json_validation_counts_every_line_and_rejects_nonobjects(tmp_path):
    p = tmp_path / 'test.log'
    p.write_bytes(b'{}\n\n[]\n{"a":1,"a":2}\n{"v":NaN}\n\xff\n{"ok":false}\n')
    result = analysis().validate_json_lines(p)
    assert result['records'] == 7
    assert result['valid_JSON_objects'] == 2
    assert result['malformed_line_numbers'] == [2, 3, 4, 5, 6]
    assert result['malformed_records'] == 5


def test_final_action_source_predicate_and_denominators():
    result = json.loads((OUT / 'result.json').read_text())
    assert result['completion_status'] == 'FINAL_POST_CLOSE_ANALYSIS_COMPLETE'
    assert result['observed_execution_state']['smoke_actions_executed'] == 10
    assert result['valid_actions'] == 8
    assert result['invalid_action_ids'] == ['SMOKE-606-POSITIVE', 'SMOKE-606-NEGATIVE']
    assert result['SOURCE_VISIBILITY_SMOKE_GATE'] == 'FAIL'
    assert result['ALL_FIVE_SOURCE_GATES_PASS'] == 'NO'
    assert result['PRIMARY_CAMPAIGN_TRIALS_EXECUTED'] == 0
    sources = json.loads((OUT / 'source_results.json').read_text())
    trace = json.loads((OUT / 'traceability.json').read_text())
    assert trace['SMOKE_TRACEABILITY_SUCCESS'] == trace['mechanically_valid_actions'] == 8
    assert trace['TOTAL'] == len(trace['chains']) == 10
    assert trace['source_evaluable_valid_actions'] == trace['evaluated_valid_actions'] == 8
    assert sources['attribution_executed']
    for rule in sources['rules']:
        if rule['RULE_ID'] == '606':
            assert rule['SOURCE_GATE'] == 'FAIL_ACTION_INVALID'
            assert all(a['ACTION_STATUS']=='ACTION_FAILED' and not a['predicate_results']
                       and not a['complete_traceability'] for a in rule['actions'])
        else:
            assert rule['SOURCE_GATE'] == 'PASS'
            assert [a['predicate_results'] for a in rule['actions']] == [['MATCH'], ['NO_MATCH']]
            for action in rule['actions']:
                assert action['required_fields_present'] and action['unambiguous']
                chain = next(c for c in trace['chains'] if c['SMOKE_ACTION_ID']==action['SMOKE_ACTION_ID'])
                assert chain['complete'] and len(chain['links']) == action['attributed_observation_count']
                for link in chain['links']:
                    assert link['raw_bytes_verified']
                    assert link['raw_locator']['file_sha256'] == link['authoritative_file_sha256']
                    assert link['applicability_and_predicate']['binding_verified']
    assert all(not c['links'] and not c['complete'] for c in trace['chains'] if '606' in c['SMOKE_ACTION_ID'])


def test_false_field_does_not_become_absent_and_invalid_action_wins():
    from evidence_first_soc.smoke_gate.protocol import source_gate
    requirement = {'required_fields':['established', 'server_name']}
    args = dict(action_valid=True, sensor_ok=True, unambiguous=True, custody_valid=True)
    assert source_gate(requirement, [{'established':False,'server_name':'synthetic.invalid'}], **args) == 'PASS'
    assert source_gate(requirement, [{'server_name':'synthetic.invalid'}], **args) == 'FAIL_REQUIRED_FIELD_ABSENT'
    assert source_gate(requirement, [{'established':False,'server_name':'synthetic.invalid'}],
                       **dict(args, action_valid=False)) == 'FAIL_ACTION_INVALID'
    assert source_gate(requirement, [{}], **dict(args, unambiguous=False)) == 'FAIL_ATTRIBUTION'


def test_completed_custody_is_distinct_from_current_replay_verification():
    custody = json.loads((OUT / 'authoritative_custody.json').read_text())
    replay = json.loads((OUT / 'replay_verification.json').read_text())
    assert custody['AUTHORITATIVE_HASH_FAILURES'] == replay['REPLAY_COPY_HASH_MISMATCHES'] == 0
    assert custody['human_verified_telemetry_files'] == replay['replay_files_verified'] == 10
    assert custody['privileged_authoritative_before_after_equal']
    assert not custody['current_privileged_telemetry_rehash_performed']
    assert not custody['source_analysis_executed_by_human_helper']
    assert replay['private_key_excluded'] and not replay['replay_created_or_overwritten']
    assert {e['file']:e['SHA256'] for e in replay['files']} == analysis().EXPECTED_TELEMETRY


def test_custody_inventory_disagreement_stops_before_source_analysis(tmp_path, monkeypatch):
    a = analysis()
    monkeypatch.setattr(a, 'ROOT', tmp_path)
    d = tmp_path / 'build/phase12d_r2_post_close'
    d.mkdir(parents=True)
    (d / 'researcher_custody.json').write_text(json.dumps(dict(
        AUTHORITATIVE_HASH_FAILURES=0, REPLAY_COPY_HASH_MISMATCHES=0,
        source_analysis_executed=False, session_id='synthetic',
        authoritative=[{'SHA256':'before'}], authoritative_after=[{'SHA256':'after'}])))
    with pytest.raises(AssertionError):
        a.verify_custody({'session_id':'synthetic'})
