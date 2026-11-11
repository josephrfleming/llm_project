"""Aggregate frozen-rule validation results; no captured values are published."""
import json
import argparse
from importlib.metadata import version
import sqlite3
import xml.etree.ElementTree as ET
from pathlib import Path
from phase11c_validate import ROOT,custody,sha,git,write,INPUT
from phase11e_validate import GOV
from evidence_first_soc.zeek_detection.rules import ARTIFACTS as OUT,frozen_hash,CONTRACTS,VERSION
from evidence_first_soc.zeek_native.layer import digest,canonical
from evidence_first_soc.bounded_history.executor import policy_binding

BASE='36970f307020984e66ea8761b59e8c505fd8252b'
WORK=ROOT/'data/lab_replay_work/phase11f_v1'


def report(name,obj):write(OUT/(name+'.json'),obj)


def main(work=WORK):
    rh=frozen_hash();runs=json.loads((work/'results.json').read_text());baseline=json.loads((work/'baseline.json').read_text())
    assert len(runs)==4 and all(r['status']=='PASS_WITH_LIMITATIONS' and r['rule_set_sha256']==rh for r in runs)
    assert all(r['hashes']==runs[0]['hashes'] and r['metrics']==runs[0]['metrics'] for r in runs)
    head=git('rev-parse','HEAD');assert head==BASE or git('rev-parse','HEAD^')==BASE
    assert git('show-ref','--tags')==baseline['tags']
    assert custody()==baseline['custody']
    changed=git('diff','--name-only',BASE).splitlines()
    allowed=lambda p:p.startswith(('src/evidence_first_soc/zeek_detection/','tests/fixtures/zeek_detection/','experiments/phase11f/')) or p in ('tests/unit/test_zeek_detection.py','scripts/phase11f_freeze.py','scripts/phase11f_validate.py','scripts/phase11f_report.py')
    assert all(allowed(p) for p in changed)
    regression=ET.parse(ROOT/'data/lab_replay_work/phase11f_regression.xml').getroot();tests=regression.findall('.//testcase')
    assert not any(t.find('failure')is not None or t.find('error')is not None for t in tests)
    test_counts=dict(passed=len(tests),failed=0,new=sum('test_zeek_detection' in t.attrib['classname'] for t in tests),
        historical=sum('test_zeek_detection' not in t.attrib['classname'] for t in tests),junit_sha256=sha(ROOT/'data/lab_replay_work/phase11f_regression.xml'))
    a=runs[0];m=a['metrics'];contracts=json.loads(CONTRACTS.read_text())
    db=sqlite3.connect('file:'+str((work/'A/state.sqlite').resolve())+'?mode=ro',uri=True)
    bound=json.loads(db.execute("SELECT value FROM execution_checkpoint WHERE key='binding'").fetchone()[0]);db.close()
    expected=digest(canonical(dict(base=policy_binding(),version=VERSION,rule_set=rh,
        code=sha(ROOT/'src/evidence_first_soc/zeek_detection/executor.py'),evaluator=sha(ROOT/'src/evidence_first_soc/zeek_detection/rules.py'))).encode())
    assert bound['policy']==expected, 'results differ from current execution code/contracts'
    old=json.loads((ROOT/'experiments/phase11e/bounded_whole_history_execution_v1/partition_invariance_results.json').read_text())
    assert a['hashes']['source']==old['canonical_hashes']['source']
    assert a['hashes']['membership']==old['canonical_hashes']['membership']
    assert m['routing_before']=={'IGNORE':11623,'INSUFFICIENT_EVIDENCE':683}
    sy=json.loads((OUT/'synthetic_validation_results.json').read_text())
    assert sy['rule_set_sha256']==rh and sy['SYNTHETIC_RULE_EXPECTATION_MISMATCHES']==0
    proof_count=sum(r['actual_predicate']=='MATCH' and r['match_proof'] is not None for r in sy['results'])
    quality={
      'conn':dict(source_fact='Reported TCP transport and responder port 65001 in a connection summary',
        why_available='Mapped conn proto and id.resp_p fields describe the sensor-observed transport and responder endpoint',
        establishes='The connection summary reports the declared transport/port pair',does_not_establish='Listening service identity, host ownership, authorization or maliciousness',
        benign='Authorized testing or legitimate use of that high port',enrichment='Service/endpoint context and independent scenario labels'),
      'dns':dict(source_fact='Reported TXT question with the exact controlled query text',
        why_available='Mapped DNS query and qtype_name describe the DNS question',
        establishes='The DNS transaction reports that question name/type',does_not_establish='Resolution success, domain ownership, exfiltration or endpoint execution',
        benign='A legitimate or controlled DNS test',enrichment='Independent request/response labels and endpoint process evidence'),
      'http':dict(source_fact='Reported POST method with the declared controlled URI prefix',
        why_available='HTTP transaction logging exposes the parsed request method and URI',
        establishes='The logged HTTP request satisfies those text properties',does_not_establish='Server-side execution, upload completion, authorization or compromise',
        benign='An authorized test application route',enrichment='Application response and independently labeled server behavior'),
      'ssl':dict(source_fact='Client SNI has the controlled suffix and Zeek reports established=true',
        why_available='TLS logging exposes client-requested SNI and the analyzer establishment flag',
        establishes='The same TLS observation reports those two properties',does_not_establish='Authenticated server identity, trust, successful file transfer or authorization',
        benign='A controlled or legitimate TLS client test',enrichment='Independent handshake/endpoint labels and certificate validation'),
      'files':dict(source_fact='HTTP analysis source and the declared artificial MIME classification',
        why_available='File-analysis observations contain source and mime_type when reported by the analyzer',
        establishes='The file-analysis record reports those metadata values',does_not_establish='Endpoint file creation, complete transfer, malware or real-wire production of an invented MIME value',
        benign='A synthetic parser/normalizer contract test',enrichment='Real sensor capability preflight and independent content/endpoint evidence'),
      'quic':dict(source_fact='QUIC observation reports the exact controlled client SNI',
        why_available='The supported QUIC mapping retains server_name from the analyzer',
        establishes='That observation reports the declared SNI text',does_not_establish='Handshake completion, authenticated destination, successful application operation or maliciousness',
        benign='A legitimate controlled QUIC client',enrichment='Sensor visibility preflight and independently labeled client/handshake evidence')}
    report('rule_manifest',dict(version=VERSION,number_of_rules=len(contracts),rule_set_sha256=rh,
        rules=[dict(rule_id=c['rule_id'],title=c['title'],origin=c['origin'],family=c['source_family'],event_types=c['event_types'],quality_review=quality[c['source_family']]) for c in contracts],
        origins={'RESEARCH_TEST_RULE':6,'STANDARD_DERIVED':0},upstream_adaptations=[],
        parser='pySigma/'+version('pysigma'),bounded_parser='bounded-ir-sigma/1.0.0 with opt-in native registry',
        count_rules=0,deferred='Host-grouped event_count does not have a native Zeek Computer binding; no aggregation support was expanded',
        production_detection_claim=False))
    per_rule={}
    for rid,row in m['by_rule'].items():
        counts={s:0 for s in ['APPLICABLE','NOT_APPLICABLE_LOGSOURCE','NOT_APPLICABLE_EVENT_TYPE','NOT_APPLICABLE_SENSOR','APPLICABLE_BUT_MISSING_REQUIRED_FIELD','UNSUPPORTED_RULE_SEMANTICS','MALFORMED_RULE']}
        predicates={'MATCH':0,'NO_MATCH':0,'MALFORMED_INPUT':0}
        for item in row['counts']:
            counts[item['applicability']]+=item['count']
            if item['predicate']:predicates[item['predicate']]+=item['count']
        per_rule[rid]=dict(title=row['title'],family=row['family'],applicability=counts,predicates=predicates,
            scope_applicable=counts['APPLICABLE']+counts['APPLICABLE_BUT_MISSING_REQUIRED_FIELD'])
    states=['APPLICABLE','NOT_APPLICABLE_LOGSOURCE','NOT_APPLICABLE_EVENT_TYPE','NOT_APPLICABLE_SENSOR','APPLICABLE_BUT_MISSING_REQUIRED_FIELD','UNSUPPORTED_RULE_SEMANTICS','MALFORMED_RULE']
    report('applicability_results',dict(rule_set_sha256=rh,source_records=m['source_records'],admitted_observations=m['admitted'],
        total_event_rule_pairs=m['pairs'],states={s:m['applicability'].get(s,0) for s in states},per_rule=per_rule,
        per_family={r['family']:dict(applicability=r['applicability'],predicates=r['predicates']) for r in per_rule.values()},
        historical_endpoint_rule_results='Unchanged; the Phase-11E inherited endpoint-only applicability pass still executes separately',
        missing_fields=m['missing_or_malformed_fields'],inapplicable_no_match_conflation=False))
    report('field_binding_results',dict(MATCH_SOURCE_TRACEABILITY_SUCCESS=m['match_source_traceability']['success'],MATCH_SOURCE_TRACEABILITY_TOTAL=m['match_source_traceability']['total'],
        real_match_traceability_status='NOT_EXERCISED_NO_REAL_MATCHES' if not m['match_source_traceability']['total'] else 'PASS',
        synthetic_match_traceability=dict(success=proof_count,total=sum(r['actual_predicate']=='MATCH' for r in sy['results']),status='PASS'),
        validation_path=['registered rule predicate','native typed fact with exact source_path and original value binding','normalized source occurrence','trace_raw replay and exact-byte re-normalization','record and whole-file SHA256; authoritative/replay custody equality'],
        forged_fact_and_changed_raw_controls='PASS: six source families',opaque_text_used=False,
        native_source_snapshot_equal_phase11e=True,authoritative_and_replay_hashes='UNCHANGED',
        raw_traceability_limitation='Real positive byte-validation branch has no natural match to exercise; synthetic positive controls exercise it independently'))
    report('real_whole_history_results',dict(status='PASS_WITH_LIMITATIONS',rule_set_sha256=rh,classification='UNLABELED_BACKGROUND',
        source_records=12310,admitted=12306,partial_admitted=683,unsupported_preserved_excluded=4,
        predicates={k:m['predicates'].get(k,0) for k in ['MATCH','NO_MATCH','MALFORMED_INPUT']},
        predicate_evaluations=m['predicate_evaluations'],matches_by_rule={r:row['predicates']['MATCH'] for r,row in per_rule.items()},
        matches_by_family={row['family']:row['predicates']['MATCH'] for row in per_rule.values()},safe_matches=m['safe_matches'],
        real_match_interpretation='OBSERVATION_SATISFIES_RULE; real-data MATCH != TRUE_POSITIVE',
        real_nonmatch_interpretation='OBSERVATION_DOES_NOT_SATISFY_RULE; not TRUE_NEGATIVE or benignness',
        DETECTION_EFFICACY='NOT_EVALUATED',rule_changes_after_real_results=0,
        whole_history_executor='DetectionExecutor subclasses and calls unchanged Phase-11E Executor; same inventory, source indexes, graph/case construction and external supervisor',
        no_exhaustive_context_or_claim_replay=True))
    report('routing_impact',dict(before=m['routing_before'],after=m['routing_after'],transitions=m['routing_transitions'],
        states_before={s:m['routing_before'].get(s,0) for s in ['IGNORE','RETAIN','INVESTIGATE','INSUFFICIENT_EVIDENCE']},
        states_after={s:m['routing_after'].get(s,0) for s in ['IGNORE','RETAIN','INVESTIGATE','INSUFFICIENT_EVIDENCE']},
        rule_match_driven_changes=sum(r['count'] for r in m['routing_transitions'] if r['matched'] and r['before']!=r['after']),
        changed_signal='One applicable QUIC rule lacks server_name; required-evidence uncertainty changes IGNORE to INSUFFICIENT_EVIDENCE. No positive rule signal exists on real data.',
        rule_match_signal='Existing rule_signal max weight 5; matches do not stack. Sufficient evidence and threshold 5 required for INVESTIGATE.',
        threshold_changes='NONE',weight_changes='NONE',rarity_changes='NONE',
        synthetic_positive_routing='Six complete positive controls become INVESTIGATE under inherited policy; no operational alert is created',
        detection_improvement_claim=False))
    report('case_semantics_results',dict(rule_matches=m['predicates'].get('MATCH',0),routing_candidates=m['admitted'],cases=m['cases'],largest_core=m['largest_core'],
        case_memberships_equal_phase11e=True,source_relations=m['source_relations'],incident_hard_edges=m['incident_hard_edges'],
        SOURCE_LINK_DOES_NOT_IMPLY_CASE_MEMBERSHIP='PASS',matches_automatically_merge_cases=False,
        synthetic_positive_and_negative_core_safety='PASS: six positive and six near-negative observations remain 12 separate singleton cores across all four configurations',
        rule_match_is_predicate=True,case_is_incident_truth=False,operational_alert_object='NOT_CREATED; no separate operational alert object exists in this path',
        operational_escalations=0,source_connection_view='Existing exact source-reference view, distinct from core CASE',
        same_scoped_uid_matching_records='PASS: two frozen matching DNS fixtures on one scoped UID remain two cases; partial quality remains INSUFFICIENT_EVIDENCE despite MATCH',
        correlation_policy='Unchanged ANCHOR_GATED_SOFT_PROMOTION; no rule/source relation added to incident allowlists'))
    report('partition_invariance_results',dict(RULE_EVALUATION_PARTITION_INVARIANCE='PASS',rule_set_sha256=rh,
        compared=['native applicability and predicates','native MATCH records','routing states and reason bindings','inherited complete graph/case state','source references'],
        configurations=[dict(**r['configuration'],hashes=r['hashes']) for r in runs],differences=0,
        semantic_hashes_exclude=['timing','physical chunk diagnostics'],logical_history='ONE'))
    peak=max(max(r['peak_rss_mib'],r['supervisor_peak_rss_mib'],max(v['sampled_stage_peak_rss_mib'] for v in r['measurements'].values())) for r in runs)
    report('performance_results',dict(rss_budget_mib=2048,wall_budget_seconds=1200,budget_result='PASS',limits_changed=False,
        maximum_observed_rss_mib=peak,evaluated_pairs=m['pairs'],predicate_evaluations=m['predicate_evaluations'],
        runs=[dict(configuration=r['configuration'],total_seconds=r['total_seconds'],peak_rss_mib=r['peak_rss_mib'],supervisor_peak_rss_mib=r['supervisor_peak_rss_mib'],
            native_operation_timings=r['native_operation_timings'],measurements=r['measurements'],disk_state_bytes=r['disk_state_bytes'],
            incremental_native_stage_seconds=sum(r['measurements'][k]['seconds'] for k in ['native_contract_build','native_applicability_predicates','native_routing_integration'])) for r in runs],
        timing_limitations=a['timing_limitation'],
        comparison_scope='Measured extension stages within each run; not subtraction against Phase-11E elapsed time, which included different bounded downstream work.',
        memory_accounting='Process ru_maxrss plus supervisor VmRSS/VmHWM; stage VmRSS sampling. Stage peaks are not summed; transient peaks can be missed.',
        concurrency='Full regression suite ran concurrently with early configurations; filesystem cache/workstation activity uncontrolled',
        full_context_claim_analysis='NOT_REPEATED'))
    (OUT/'README.md').write_text(f'''# Phase 11F — native Zeek detection contracts and controlled validation V1

Status: PASS_WITH_LIMITATIONS. RULE_EVALUATION_PARTITION_INVARIANCE = PASS. SYNTHETIC_RULE_EXPECTATION_MISMATCHES = 0.

Six RESEARCH_TEST_RULEs cover conn, DNS, HTTP, TLS, file analysis and QUIC using existing mapped facts and bounded Sigma operators. They are controlled contract probes, not production detections. Frozen ruleset SHA256: `{rh}`. Rule files, contracts and synthetic expectations were frozen before real evaluation and never changed in response to results.

All 59 synthetic expectations pass, including six positives, six near-negatives, six inapplicable controls, six missing-field controls and 17 mutations. All 24 synthetic MATCH results trace to raw bytes. Complete regression: {test_counts['passed']} passed ({test_counts['new']} new, {test_counts['historical']} historical).

The unchanged Phase-11E executor is extended by an opt-in subclass. All four required chunk/order configurations execute 12,306 observations as one logical history under the original 2048 MiB / 1200 second caps. The native rules produce 73,836 pairs: 12,276 APPLICABLE, one applicable missing SNI and 61,559 event-type inapplicable. There are zero real matches and 12,276 nonmatches. Real MATCH would mean only OBSERVATION_SATISFIES_RULE, not TRUE_POSITIVE. This dataset remains UNLABELED_BACKGROUND and NOT_A_NEW_HOLDOUT; efficacy is not evaluated.

Routing changes from 11,623 IGNORE / 683 INSUFFICIENT_EVIDENCE to 11,622 / 684 due to the single applicable missing QUIC server_name. There are no match-driven state changes, threshold changes or new operational alerts. All 12,306 case memberships remain singleton and equal Phase 11E. Source linkage, rule matches and incident membership remain separate.

Reproduce with `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python scripts/phase11f_validate.py --work data/lab_replay_work/<fresh-directory>`. It verifies the existing freeze, reruns synthetic expectations, then reuses the original resource supervisor for real workers. Never rerun the one-time freeze script to overwrite a freeze. The report publisher accepts `--work data/lab_replay_work/<fresh-directory>` and verifies the current execution code/contract binding against the recorded run. Run `PYTHONDONTWRITEBYTECODE=1 .venv/bin/pytest -q --junitxml=data/lab_replay_work/phase11f_regression.xml`, then `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python scripts/phase11f_report.py` to verify/publish safe aggregates.

Historical files, the 10,000-event guard, Phase-11B/C/D/E artifacts, tags, source hashes and raw telemetry are unchanged. Private runtime state stays ignored under data/. No capture, provider call, attack, containment or operational escalation occurred. This is model-assisted engineering, not zero total model activity.

LABELED_CAMPAIGN_RULE_READINESS = READY_WITH_LIMITATIONS. The artificial MIME marker is not guaranteed to be emitted by real Zeek traffic; source visibility must be independently checked in a future campaign. Endpoint/authentication, behavioral aggregation and enrichment gaps remain.

Next direction: BEGIN_CONTROLLED_LABELED_CAMPAIGN, restricted to source-producible frozen conditions with independently predeclared labels and sensor preflight; no campaign was run here.
''')
    # Scan all new tracked candidates for exact private captured identifiers; print no values.
    paths=sorted({*(p for p in OUT.rglob('*') if p.is_file()),
        *(p for p in (ROOT/'src/evidence_first_soc/zeek_detection').rglob('*') if p.is_file()),
        *(p for p in (ROOT/'tests/fixtures/zeek_detection').rglob('*') if p.is_file()),
        ROOT/'tests/unit/test_zeek_detection.py',ROOT/'scripts/phase11f_freeze.py',ROOT/'scripts/phase11f_validate.py',ROOT/'scripts/phase11f_report.py'})
    paths=[p for p in paths if '__pycache__' not in str(p) and p.name!='integrity_manifest.json']
    private=set()
    for p in INPUT.glob('*.log'):
        for line in p.open():
            for k,v in json.loads(line).items():
                if k in ('uid','fuid','query','host','uri','server_name','subject','issuer','fingerprint','id.orig_h','id.resp_h') and isinstance(v,str) and len(v)>=6:private.add(v)
    assert not any(v in p.read_text() for p in paths for v in private), 'private captured identifier scan failed; values suppressed'
    historical=git('ls-tree','-r','--name-only',BASE).splitlines()
    report('integrity_manifest',dict(version=VERSION,previous_head=BASE,branch='phase11f/zeek-native-detection-contracts',rule_set_sha256=rh,
        tests=test_counts,historical_tags_unchanged=True,tags_sha256=digest(baseline['tags'].encode()),
        historical_files_unchanged=True,baseline_content_binding=digest(canonical([(p,sha(ROOT/p)) for p in historical]).encode()),
        authoritative_and_replay_hashes='UNCHANGED',source_snapshot_sha256=a['hashes']['source'],
        privacy_scan=dict(result='PASS',new_files=len(paths),private_identifiers_checked=len(private)),
        artifacts={str(p.relative_to(ROOT)):sha(p) for p in paths},governance=GOV,
        raw_and_runtime_tracking='Ignored data/; final git staging verification required',
        manifest_binding='Manifest excluded from its own hash inventory; containing git commit binds it.'))
    print(json.dumps(dict(status='PASS_WITH_LIMITATIONS',tests=test_counts,rule_hash=rh,partition_invariance='PASS',artifacts=len(list(OUT.iterdir())))))

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--work',type=Path,default=WORK);args=parser.parse_args();main(args.work)
