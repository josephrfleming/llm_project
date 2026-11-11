"""Serialize the observed permission-gated Phase12B attempt. Offline: never retries capture."""
import json
import subprocess
import sys
from pathlib import Path
from datetime import datetime, timezone
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'scripts'))
from phase11c_validate import custody
from evidence_first_soc.campaign_execution.audit import verify_protocol,file_hash,RULES,PREFIX,VERSION
P=ROOT/'experiments/phase12a/labeled_campaign_preflight_v1'
OUT=ROOT/'experiments/phase12b/controlled_labeled_campaign_v1'
BASE='8e419b2c4307e8963389729538a762c05912b754'
def write(name,obj):
    (OUT/name).write_text(json.dumps(obj,sort_keys=True,indent=2)+'\n')
def main():
    OUT.mkdir(parents=True,exist_ok=True)
    verified=verify_protocol(ROOT)
    assessment=json.loads((P/'source_producibility_assessment.json').read_text())
    assert all(file_hash(Path(path))==h for path,h in assessment['installed_script_hashes'].items())
    preserved=custody()
    tags=subprocess.check_output(['git','show-ref','--tags'],text=True).splitlines()
    assert tags==json.loads((P/'campaign_integrity_manifest.json').read_text())['historical_tags']
    probe=dict(capture_available=False,pcap_activate_result=-8,diagnostic='Attempt to create packet socket failed - CAP_NET_RAW may be required',packet_reads=0,traffic_generated=0,interface='lo')
    # These are the two completed tool invocations, not new probes or generated measurements.
    write('protocol_verification.json',dict(**verified,baseline=BASE,installed_zeek_version='8.0.6',installed_script_hashes_verified=len(assessment['installed_script_hashes']),historical_custody=preserved,historical_tags=tags,
        capture_permission_attempts=[dict(environment='workspace_sandbox',**probe),dict(environment='approved_outside_sandbox',**probe)],
        zeek_file_capabilities=[],zeek_mode='-rwxr-xr-x',service_binding_check='NOT_REACHED_CAPTURE_PERMISSION_PREREQUISITE_FAILED',
        capture_command_execution='NOT_STARTED',probe_code_sha256=file_hash(ROOT/'scripts/phase12b/preflight.py'),
        interpretation='Permission failure persisted outside sandbox; no root/capability/account/firewall changes attempted. No source semantics observed.'))
    write('smoke_session_manifest.json',dict(status='NOT_STARTED_SENSOR_PREFLIGHT_FAILURE',session_id=None,capture_started=None,capture_closed=None,capture_command_executed=False,sensor_version='8.0.6',interface='lo',
        planned_naming='<UTC>-phase12b-3f562a79c2bb-smoke',authoritative_directory=None,replay_directory=None,source_records=0,source_files=[],
        custody='NOT_APPLICABLE_NO_CAPTURE',authoritative_hash_failures=0,replay_hash_mismatches=0,hash_comparisons_performed=0,
        services_started=0,capture_sessions_started=0,pcap_packet_reads=0))
    conditions=json.loads((P/'trial_conditions.json').read_text())
    plans=[]
    for rule in RULES:
        for label in ('POSITIVE','NEGATIVE'):
            c=next(c for c in conditions if c['rule_id']==PREFIX+rule and c['planned_label']==label)
            plans.append(dict(TRIAL_ID=f'SMOKE-{rule}-{label}',CONDITION_ID=c['CONDITION_ID'],rule_id=c['rule_id'],family=c['family'],planned_label=label,expected_rule_result=c['expected_result'],execution_status='NOT_EXECUTED',action_label=None))
    write('smoke_ground_truth.json',dict(status='PLANNED_ONLY_NO_ACTION_JOURNAL',planned_actions=plans,executed_actions=[],planned=10,executed=0,invalid_actions=0,replacements=0,
        detector_independent_labels='PASS_BY_CONSTRUCTION_NO_EXECUTED_LABELS',final_action_journal_sha256=None,
        caveat='Planned labels are prospective conditions, not claims that actions were performed. No ACTION_FAILED or SOURCE_VISIBILITY_FAILED trial labels were fabricated.'))
    rows=[dict(rule_id=PREFIX+r,family=next(c['family'] for c in conditions if c['rule_id']==PREFIX+r),SOURCE_GATE='FAIL_SENSOR_ERROR',source_semantics_evaluated=False,
        planned_actions=2,executed_actions=0,observations=0,required_field_checks_performed=0,reason='GLOBAL_CAPTURE_PERMISSION_PREREQUISITE_FAILED_BEFORE_ACTIONS') for r in RULES]
    write('smoke_source_visibility_results.json',dict(rules=rows,interpretation='FAIL_SENSOR_ERROR is a blocking prerequisite status, not an observed family-specific visibility failure. One global permission failure blocks all five gates.'))
    write('smoke_rule_results.json',dict(status='NOT_EVALUATED_NO_CAPTURE_OR_ACTIONS',results=[dict(TRIAL_ID=p['TRIAL_ID'],rule_id=p['rule_id'],applicability=None,predicate=None,predicate_evaluated=False) for p in plans],
        evaluated_pairs=0,predicate_evaluations=0,matches=0,no_matches=0,smoke_excluded_from_primary_endpoint=True))
    write('smoke_gate_decision.json',dict(ALL_FIVE_SOURCE_GATES_PASS='NO',rules={r:'FAIL_SENSOR_ERROR' for r in RULES},
        PHASE12B_EXECUTION='NOT_STARTED_CAPTURE_PERMISSION_UNAVAILABLE',PRIMARY_CAMPAIGN='NOT_STARTED_SOURCE_GATE_FAILURE',CONTROLLED_LABELED_CAMPAIGN='NOT_EVALUATED',
        smoke_actions_executed=0,CAMPAIGN_TRIALS_EXECUTED=0,rule_605='EXCLUDED_SOURCE_NOT_RELIABLY_PRODUCIBLE',rule_606='CONDITIONAL_GATE_NOT_PASSED',
        frozen_stop_authority='Phase12A capture_protocol.md: Live capture privilege is unverified: Phase12B must stop if unavailable, with no automatic capability, account or firewall changes.'))
    per_rule=[dict(rule_id=PREFIX+r,planned_positive=5,planned_negative=5,executed_positive=0,executed_negative=0,evaluable_positive=0,evaluable_negative=0,
        expected_matches_observed=0,expected_matches_not_observed=0,expected_nonmatches_confirmed=0,unexpected_matches=0,invalid_trials=0,replacements=0,unevaluable_executed_trials=0,not_executed_trials=10) for r in RULES]
    write('primary_gate_audit.json',dict(PRIMARY_CAMPAIGN='NOT_STARTED_SOURCE_GATE_FAILURE',CONTROLLED_LABELED_CAMPAIGN='NOT_EVALUATED',planned_trials=50,executed_trials=0,rules=per_rule,
        RULE_EXPECTATION_CONCORDANCE=dict(concordant=0,evaluable=0,fraction=None,status='NOT_EVALUATED'),
        FINAL_GROUND_TRUTH_MANIFEST=dict(status='NOT_CREATED_NO_ACTIONS',sha256=None),trial_source_binding='NOT_EVALUATED_NO_TRIALS',
        TRIAL_SOURCE_TRACEABILITY=dict(success=0,total=0,status='NOT_EVALUATED'),
        routing=dict(IGNORE=0,RETAIN=0,INVESTIGATE=0,INSUFFICIENT_EVIDENCE=0,status='NOT_EVALUATED'),
        PRIMARY_RULE_PARTITION_INVARIANCE='NOT_EVALUATED_NO_PRIMARY_EVIDENCE',
        failure_localization=dict(stage='SENSOR_VISIBILITY',substage='CAPTURE_PERMISSION_PREFLIGHT',scope='GLOBAL_PRECONDITION',trial_level_failures=0,source_semantics_evaluated=False),
        performance=dict(new_source_records=0,normalized_records=0,rule_event_pairs=0,predicate_evaluations=0,capture_duration_seconds=None,primary_execution_seconds=None,whole_history_seconds=None,rule_evaluation_seconds=None,peak_rss_mib=None,reason='NO_CAPTURE_OR_PRIMARY_ANALYSIS'),
        governance=dict(LOCAL_MODEL_DECISION='STOP_LOCAL_MODEL_LINE',FRONTIER_COMPARATOR='NOT_JUSTIFIED_YET',EXPERIMENTAL_PROVIDER_CALLS=0,ATTACK_EXECUTION=0,CONTAINMENT_ACTIONS=0,NEW_TELEMETRY_COLLECTION=0,CAMPAIGN_TRIALS_EXECUTED=0),
        next_direction='OTHER',next_step='Resolve authorized loopback capture access before a separately authorized execution attempt; preserve this failure and all frozen sensor/rule conditions. No source semantic repair is justified by this attempt.'))
    (OUT/'README.md').write_text('''# Phase12B: smoke-gated execution attempt

CONTROLLED_LABELED_CAMPAIGN = NOT_EVALUATED
PRIMARY_CAMPAIGN = NOT_STARTED_SOURCE_GATE_FAILURE

All required frozen hashes and the randomized order passed verification. The loopback libpcap open/close capability probe failed with result -8 (permission denied), both in the sandbox and after approved execution outside it. No packets were read. Zeek has no file capabilities or setuid bit. The frozen capture protocol requires stopping if capture privilege is unavailable; no privileges, accounts, firewall, services, rules, mappings or protocol files were changed.

Smoke: 10 planned, 0 executed. Primary: 50 planned, 0 executed. No services, capture sessions, raw files, replay copies, or action journals were created. All five gates have blocking FAIL_SENSOR_ERROR status, with source_semantics_evaluated=false. This is one global prerequisite failure, not five empirical protocol failures. Rule605 remains excluded; QUIC remains conditional and untested.

No concordance, routing, traceability, primary partition-invariance or campaign performance result exists. Empty denominators are null/NOT_EVALUATED, never 0% or 100%. Synthetic offline regression outcomes are not campaign observations.

The added audit code preserves Phase12A analysis: sufficient raw evidence plus a failed detector stage is an evaluable discordance, not a denominator exclusion. No primary analysis was applied in this attempt. Tests cover frozen hashes/order, all-five gating, eligibility, independent labels, inclusive attribution windows, replacements, concordance, byte traceability and synthetic bounded partition invariance.

Next direction: OTHER — resolve authorized loopback capture access before a separately authorized attempt. This result does not justify changing a source predicate or sensor behavior. The existing frozen stop was obeyed; campaign execution was not improvised using elevated privileges.

DETECTION_EFFICACY = NOT_ESTABLISHED_BEYOND_CONTROLLED_TEST_CONDITIONS
PRODUCTION_DETECTION_VALIDITY = NOT_ESTABLISHED
LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE
FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET
EXPERIMENTAL_PROVIDER_CALLS = 0
ATTACK_EXECUTION = 0
CONTAINMENT_ACTIONS = 0
NEW_TELEMETRY_COLLECTION = 0
CAMPAIGN_TRIALS_EXECUTED = 0
''')
    files=[p for p in OUT.rglob('*') if p.is_file() and p.name!='integrity_manifest.json']
    files+=list((ROOT/'src/evidence_first_soc/campaign_execution').glob('*.py'))+list((ROOT/'scripts/phase12b').glob('*.py'))+[ROOT/'tests/test_phase12b_audit.py']
    write('integrity_manifest.json',dict(version=VERSION,baseline=BASE,files={str(p.relative_to(ROOT)):file_hash(p) for p in sorted(files)},
        frozen_protocol_verification=verified,historical_tags=tags,historical_source_custody='PASS',raw_new_telemetry='NONE',replay_copies='NONE',
        report_kind='PREFLIGHT_FAILURE_AUDIT_NOT_CAMPAIGN_EXECUTION_OUTPUT'))
    print(json.dumps(dict(audit='WRITTEN',smoke_actions=0,primary_trials=0,protocol='PASS',historical_custody='PASS')))
if __name__=='__main__':main()
