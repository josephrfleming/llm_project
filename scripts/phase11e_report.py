"""Publish only safe aggregate Phase-11E artifacts from completed bounded runs."""
import argparse
import json
import re
import sqlite3
import xml.etree.ElementTree as ET
from pathlib import Path
from phase11c_validate import ROOT, INPUT, SOURCE, custody, sha, git, write
from phase11e_validate import OUT, BASE, GOV
from evidence_first_soc.zeek_native.layer import canonical, digest
from evidence_first_soc.bounded_history import VERSION
from evidence_first_soc.bounded_history.executor import policy_binding


def report(name,obj): write(OUT/(name+'.json'),obj)


def publish(work):
    runs=json.loads((work/'results.json').read_text())
    assert len(runs)==4 and all(r['status']=='PASS_WITH_LIMITATIONS' for r in runs)
    equal=all(r['hashes']==runs[0]['hashes'] for r in runs)
    assert equal
    a=runs[0];m=a['metrics'];sample=a['downstream']
    previous=json.loads((ROOT/'experiments/phase11c/zeek_native_evidence_v1/partition_invariance_results.json').read_text())
    assert a['hashes']['source']==previous['partitions'][0]['digest']
    assert all(r['metrics']['cross_chunk']['historical_source_groups_admitted']==18 for r in runs)
    assert all(r['metrics']['cross_chunk']['missing_graph_source_links']==0 for r in runs)
    assert all(r['metrics']['population']==m['population'] and r['metrics']['routing']==m['routing'] for r in runs)
    assert all(r['sample_manifest']==a['sample_manifest'] for r in runs)
    regression=ET.parse(ROOT/'data/lab_replay_work/phase11e_regression.xml').getroot()
    cases=regression.findall('.//testcase')
    failed=[c.attrib['name'] for c in cases if c.find('failure') is not None or c.find('error') is not None]
    assert not failed
    new=[c for c in cases if 'test_bounded_history' in c.attrib.get('classname','')]
    tests=dict(total=len(cases),passed=len(cases)-len(failed),failed=len(failed),new_phase11e=len(new),
        historical_regressions=len(cases)-len(new),command='PYTHONDONTWRITEBYTECODE=1 .venv/bin/pytest -q',
        junit_sha256=sha(ROOT/'data/lab_replay_work/phase11e_regression.xml'))
    baseline=json.loads((work/'baseline.json').read_text())
    head=git('rev-parse','HEAD')
    assert head==BASE or git('rev-parse','HEAD^')==BASE
    assert git('show-ref','--tags')==baseline['tags']
    changed=git('diff','--name-only',BASE).splitlines()
    assert all(p.startswith(('experiments/phase11e/','src/evidence_first_soc/bounded_history/')) or p in ('scripts/phase11e_validate.py','scripts/phase11e_report.py','tests/unit/test_bounded_history.py') for p in changed)
    binding_db=sqlite3.connect('file:'+str((work/'A/state.sqlite').resolve())+'?mode=ro',uri=True)
    binding=json.loads(binding_db.execute("SELECT value FROM execution_checkpoint WHERE key='binding'").fetchone()[0])
    binding_db.close()
    assert binding['policy']==policy_binding(), 'results do not match current execution implementation/contracts'
    current=custody()
    assert current==baseline['custody']
    report('historical_guard_preservation',dict(status='PASS',historical_guard=10000,
        frozen_head=BASE,code_paths=['routing.engine.route','routing.indexed_engine.route','source_aware.routing.route'],
        synthetic_10001_rejection_tests='PASS: frozen and INDEXED_V1 guards checked before duplicate replay or raw lookup',
        successor_10001_incremental_fixture='PASS',historical_code_changes=[],tests=tests))
    report('input_population',dict(**m['population'],historical_phase11b_supported=12298,
        difference_explanation='Eight additionally admitted partial source observations: four weird records without UID and four x509 records; no invented connection identity.',
        unsupported_preserved='All four unsupported records remain in hash-bound source inventory, excluded from routing and core cases.',
        raw_endpoint_roles=dict(records_with_both_roles=12298,ipv6_occurrences_per_role=6331),custody=current))
    report('global_state_results',dict(**m['global_state'],hash=a['hashes']['global_counts'],
        requires_complete_history=['source inventory and snapshot','ordered sparse entity adjacency','immutable hard components','soft anchor ambiguity resolution','final memberships and identities'],
        routing_global_knowledge='Separate external rarity history is explicitly empty. No weighted rarity, endpoint temporal, severity or applicable Sigma signals exist in this native profile.',
        partial_chunk_decisions=False,ingestion_order_is_event_time=False))
    report('routing_results',dict(**m['routing'],states={s:m['routing']['distribution'].get(s,0) for s in ['IGNORE','RETAIN','INVESTIGATE','INSUFFICIENT_EVIDENCE']},
        applicability_states={s:m['routing']['applicability'].get(s,0) for s in ['APPLICABLE','NOT_APPLICABLE_LOGSOURCE','NOT_APPLICABLE_EVENT_TYPE','NOT_APPLICABLE_SENSOR','APPLICABLE_BUT_MISSING_REQUIRED_FIELD','UNSUPPORTED_RULE_SEMANTICS','MALFORMED_RULE']},
        partition_differences=0,matches=0,no_matches=0,
        quality_comparison=dict(phase11d_fixed_historical_quality={'IGNORE':12298},
            phase11e_same_historical_population={'IGNORE':11623,'INSUFFICIENT_EVIDENCE':675},
            additional_native_partial_observations=8,
            reason='Explicit native quality binding: source PARTIAL/diagnostics remain incomplete evidence, including conn opaque ip_proto. Not a missing-Image or threshold change.'),
        broader_mixed_sensor_streaming_router='NOT_IMPLEMENTED; applicable Zeek contracts fail closed rather than skip predicates'))
    report('graph_results',dict(**m['graph'],incident_hard_relations=m['graph']['relation_classes'].get('INCIDENT_HARD',0),
        relation_class_note='ENTITY and PROVENANCE are sensor/derivation bindings, distinct from incident-hard relations; SOURCE never enters case grouping.',
        graph_inventory_and_relation_persistence='SQLite tables with foreign keys, bounded cache, disk-backed sorting',
        sparse_relation_reference_test='PASS against historical builder on independently specified synthetic network records',
        time_contract='Original numeric timestamp retained; compare same scoped source clock within 60 seconds. Family-specific timestamp meanings remain source observations, not proof of causality.'))
    report('case_results',dict(**m['cases'],policy='ANCHOR_GATED_SOFT_PROMOTION',
        SOURCE_LINK_DOES_NOT_IMPLY_CASE_MEMBERSHIP='PASS',
        allowlists={'incident_hard':['SAME_PROCESS','PROCESS_OPENED_CONNECTION','PROCESS_PARENT_OF'],
                   'soft':['TEMPORALLY_NEAR','SAME_HOST','SHARED_USER','SHARED_DESTINATION','SHARED_PROCESS_LINEAGE','POSSIBLY_SAME_SESSION','POSSIBLY_RELATED'],
                   'source_relations_in_case_union':[]},
        synthetic_cross_chunk_merge='PASS; exact hard anchor plus independent direct support; matches frozen Phase-7 policy evaluator',
        real_cross_chunk_multi_event_case='NOT_AVAILABLE; native data provide no endpoint hard anchors',
        malicious_membership_accuracy='NOT_EVALUATED'))
    report('case_revision_results',dict(total=m['cases']['revisions'],actions=m['cases']['journal_actions'],
        replay='PASS',final_revision_state_hash=a['hashes']['case_revision'],
        binding='Previous journal hash, prior root revisions, triggering record/accepted relation, policy/version, canonical final membership digest',
        storage='Append-only within an execution; incomplete derivative stages restart from immutable source inventory',
        synthetic_create_merge_revise_finalize='PASS',tamper_rejection='PASS'))
    report('partition_invariance_results',dict(WHOLE_HISTORY_PARTITION_INVARIANCE='PASS',
        canonical_tables=list(a['hashes']),canonical_hashes=a['hashes'],
        configurations=[dict(**r['configuration'],hashes=r['hashes'],status=r['status']) for r in runs],
        physical_order_excluded=['ingestion position','chunk diagnostic','wall clock timings','nonsemantic SQL write order'],
        case_sample_invariance='PASS',worker_scheduling='No parallel semantic workers; sorted immutable-state traversal has no scheduling input',
        scope='Complete native capture core routing, graph and cases, plus source memberships; not exhaustive downstream context/claim equivalence'))
    db=sqlite3.connect('file:'+str((work/'A/state.sqlite').resolve())+'?mode=ro',uri=True)
    entity_cross=dict(db.execute('''SELECT kind,count(*) FROM
        (SELECT n.id,n.kind FROM nodes n JOIN edges g ON g.b=n.id AND g.class='ENTITY'
         JOIN historical_batch h ON h.event=g.a GROUP BY n.id,n.kind HAVING count(DISTINCT h.batch)>1)
        GROUP BY kind'''))
    relation_cross=dict(db.execute('''SELECT g.relation,count(*) FROM edges g
        JOIN historical_batch a ON a.event=g.a JOIN historical_batch b ON b.event=g.b
        WHERE a.batch!=b.batch GROUP BY g.relation'''))
    db.close()
    report('cross_chunk_relation_results',dict(per_configuration=[dict(configuration=r['configuration'],**r['metrics']['cross_chunk'],
        cross_processing_chunk_cases=r['metrics']['cases']['cross_processing_chunk_cases']) for r in runs],
        complete_historical_source_groups='18/18',phase11c_source_digest_equal=True,
        historical_cross_batch_entity_nodes=entity_cross,historical_cross_batch_relations_by_type=relation_cross,
        entity_crossing_definition='Entity asserted by records in more than one historical batch; not pairwise entity edges or machine identity.',
        missing_source_members=0,missing_graph_source_links=0,
        interpretation='Physical chunks are storage boundaries; capture-wide soft edges and source memberships cross them. Real cases stay singleton because no hard anchors exist.'))
    report('downstream_sample_manifest',a['sample_manifest'])
    report('downstream_sample_results',dict(**sample,
        context_count_semantics='Retrieval occurrences summed over sampled cases, not unique capture records; the two cases can reference the same connection. First-page selection is pagination, not context ranking.',
        sample_comparison='Deterministic category selection written locally before rendering; identical across all four configurations',
        whole_history_context='NOT_EVALUATED_EXHAUSTIVELY',whole_history_claim_analysis='NOT_EVALUATED_EXHAUSTIVELY'))
    report('traceability_results',dict(OBSERVATION_TRACEABILITY_SUCCESS=a['observation_traceability']['success'],
        OBSERVATION_TRACEABILITY_TOTAL=a['observation_traceability']['total'],
        SAMPLED_RAW_BYTE_TRACEABILITY_SUCCESS=sample['raw_success'],SAMPLED_RAW_BYTE_TRACEABILITY_TOTAL=sample['raw_total'],
        complete_check='Every admitted source locator: file hash, exact offset, byte length, record hash checked against streamed replay input; authoritative hashes separately equal.',
        sample_check='Native trace_raw additionally re-normalizes exact bytes and checks full observation equality; Levels 0-5 preserve selected record binding.',
        source_relationship_integrity='All 12352 source relations retained; canonical native index equals Phase 11C; all connection edges bind original source links.',
        sensor_report_not_independent_truth=True))
    conservative_peak=max(max(r['peak_rss_mib'],r['supervisor_peak_rss_mib'],max(v['sampled_stage_peak_rss_mib'] for v in r['measurements'].values())) for r in runs)
    report('memory_results',dict(rss_budget_mib=2048,unit='MiB',conservative_maximum_reported_rss_mib=conservative_peak,
        kernel_counter_note='VmRSS/VmHWM and ru_maxrss are sampled through different kernel interfaces and can differ slightly; retain both and use their maximum for conservative resource accounting.',
        runs=[dict(configuration=r['configuration'],peak_rss_mib=r['peak_rss_mib'],supervisor_peak_rss_mib=r['supervisor_peak_rss_mib'],
          stages={k:{x:v[x] for x in v if x!='seconds'} for k,v in r['measurements'].items()}) for r in runs],
        accounting='Overall ru_maxrss process high-water, independent supervisor VmRSS/VmHWM polling; stage VmRSS samples separate from lifetime high-water. Stage peaks are not summed.',
        python_tracked_allocation='NOT_MEASURED',brief_stage_peak_sampling_limitation=True,
        exceeded=False,maximum_budget_fraction=conservative_peak/2048))
    report('performance_results',dict(runs=[dict(configuration=r['configuration'],total_seconds=r['total_seconds'],events_per_second=r['events_per_second'],
        peak_rss_mib=r['peak_rss_mib'],disk_state_bytes=r['disk_state_bytes'],retained_temporary_bytes=r['retained_temporary_bytes'],
        observed_disk_and_journal_peak_bytes=r['supervisor_observed_disk_state_and_journal_peak_bytes'],
        stages=r['measurements']) for r in runs],
        stage_accounting='Disjoint named stages; inventory combines normalization and source-index writes; global-summary stage also persists entity graph; relation stage combines generation and indexing. Total includes unassigned overhead.',
        wall_budget_seconds=1200,exceeded=False,
        disk_limitation=runs[0]['disk_sampling_limitation'],
        measurement_environment='Local development workstation; filesystem cache and other local test workload uncontrolled. Not a benchmark guarantee.',
        optional_capacity_curve='NOT_EXECUTED; four full-history partition tests and synthetic 10001-event test suffice for this feasibility phase',
        preliminary_instrumentation_run='Four initial runs passed; retained privately in phase11e_v1. Final measurements use phase11e_v2 with separate stage RSS samples. Limits unchanged.'))
    report('checkpoint_results',dict(version='bounded-whole-history/1.0.0',status='PASS',
        source_hash_mismatch_rejected=True,policy_hash_mismatch_rejected=True,implementation_version_bound=True,
        duplicate_replay_prevention='PASS: repeated exact source occurrence is idempotent; conflicting body rejected by native index',
        completed_range='Source inventory sealed by canonical hash; stage metadata identifies completed global/routing/graph/case phases.',
        safe_restart='PASS: reopen bound source inventory, idempotent ingestion and rebuild derived state; canonical output unchanged',
        resume_scope='Minimal safe restart, not mid-stage continuation. Incomplete derivative tables are not published and may be rebuilt.',
        final_publication='Final seal only after integrity, bounded downstream and resource checks; supervisor removes final seal on over-budget termination.'))
    report('resource_limit_failure_test',dict(status='PASS',synthetic_tests=[c.attrib['name'] for c in new if any(k in c.attrib['name'] for k in ('resource_limit','wall_limit','memory_limit'))],
        initial_low_rss_cap_mib=0.01,mid_run_rss_cap_mib=0.01,wall_failure='synthetic monotonic origin advanced beyond cap',
        result='PERFORMANCE_LIMIT',corrupt_final_state=False,workstation_exhaustion_attempted=False,
        handling='Initial failure creates no database; interrupted-stage failure retains source-bound checkpoint without a final seal. Supervisor also stops and unseals over-budget workers.'))
    (OUT/'historical_comparison.md').write_text('''# Historical comparison

Phase 11B rejected full input above 10,000 events, then executed 50 independent bounded audit batches over 12,298 observations. Cross-batch core relationships were unevaluated. Those results and the explicit compatibility correction are unchanged.

Phase 11C preserved 12,310 native source records and exact source linkage. Phase 11D reclassified applicability and introduced connection views; its routing comparison held historical IR quality fixed. Neither phase evaluated full-history core correlation.

Phase 11E admits 12,306 accepted/partial native observations in one logical history. It freezes complete indexes before routing and relationship evaluation and finalizes cases across the full capture. Eight additional partial observations explain the population difference; no unsupported records are discarded from custody.

No claim of reproducing an unmeasured historical whole-history result is made. Native quality binding is explicitly new: PARTIAL/diagnostics stay incomplete evidence. Source semantics, thresholds, weights, empty external rarity history and anchor-gated policy remain fixed. Singleton grouping inventory is neither alerts nor operational escalation. No efficacy comparison is possible on this previously inspected unlabeled background data.
''')
    (OUT/'architecture_decision.md').write_text('''# Architecture decision

Accept BOUNDED_WHOLE_HISTORY_ZEEK_V1 for this native Zeek execution profile with PASS_WITH_LIMITATIONS. Keep all historical executors and their 10,000-event guard unchanged. Reuse local SQLite for the immutable source inventory and bounded mutable graph/routing/case state. No external service is needed.

Global ordered indexes and immutable anchors precede final decisions. The SQL case journal replays revisions without retaining the full journal in Python. SOURCE, ENTITY and PROVENANCE edges are excluded from incident-hard union. Soft support retains the Phase-7 threshold, host safeguard, immutable anchors and bridge/ambiguity vetoes. Separate typed graph node/edge identities bind the complete native snapshot and implementation; they are not historical identifiers.

The current native profile has no applicable endpoint rules, endpoint execution identities or external rarity history. Zero weighted signals and no hard anchors follow from those contracts, not a shortcut based on observed routing results. New applicable rules or mixed endpoint inputs require a separately validated global predicate/window profile; this executor fails closed instead of claiming support. Native partial-quality binding is versioned explicitly and does not reinterpret Phase 11D's fixed-quality comparison.

Whole-history core execution is now evaluated within the laboratory envelope. General context ranking, exhaustive claim generation, automatic operational escalation, arbitrary future workloads, detection efficacy and robust mid-stage resume are not established. RSS samples may miss brief stage-local peaks; overall process high-water and the independent supervisor enforce the cap. SQLite unlinked temporary-file peaks are not measured.

Exactly one next direction: ADD_SOURCE_APPROPRIATE_ZEEK_DETECTION_RULES. Current contracts produce no applicable Zeek evaluations; capacity alone cannot make those endpoint-only rules useful to the native observations. A future task should specify source-appropriate deterministic contracts and synthetic positive/negative tests before any efficacy evaluation.
''')
    (OUT/'README.md').write_text(f'''# Phase 11E — bounded whole-history deterministic execution V1

WHOLE_HISTORY_CORE_EXECUTION = PASS_WITH_LIMITATIONS
WHOLE_HISTORY_PARTITION_INVARIANCE = PASS

One logical native Zeek history: {m['population']['WHOLE_HISTORY_SUPPORTED_OBSERVATIONS']} admitted observations from 12,310 preserved source records, including 683 partial observations; four unsupported records remain auditable. All four physical configurations produce identical canonical core state and the same Phase-11C source digest. All 18 historical cross-batch connection groups remain complete.

The graph has {m['graph']['nodes']} nodes and {m['graph']['edges']} edges, including {m['graph']['relation_classes']['SOFT']} soft relations and 12,352 source relations. There are no incident-hard anchors. {m['cases']['cases']} singleton core groups do not represent alerts. Routing produces 11,623 IGNORE and 683 INSUFFICIENT_EVIDENCE outcomes under explicit native quality binding; INVESTIGATE and RETAIN are zero. Thresholds and rules are unchanged.

Run `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python scripts/phase11e_validate.py --work data/lab_replay_work/<fresh-directory>`, then `PYTHONDONTWRITEBYTECODE=1 .venv/bin/pytest -q --junitxml=data/lab_replay_work/phase11e_regression.xml`, then `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python scripts/phase11e_report.py --work data/lab_replay_work/<fresh-directory>`. Publication accepts the preserved baseline or its single Phase-11E successor commit and verifies the current executor policy/code binding. Existing work directories are never overwritten. Each run has 2048 MiB RSS and 1200 seconds wall budget, bounded SQLite state, and no final seal after failure. Private state is ignored and rebuildable.

The native Zeek profile is intentionally narrower than a general mixed-sensor streaming router. General context ranking and exhaustive claims remain unevaluated; only a predeclared bounded sample uses source-linked context, next-evidence, semantic claims and raw disclosure. The dataset is UNLABELED_BACKGROUND and NOT_A_NEW_HOLDOUT. Directory suffix `20min` is historical, not verified duration; source timestamp meanings remain unchanged.

Validation: {tests['passed']} tests passed ({tests['new_phase11e']} new, {tests['historical_regressions']} historical). Historical files, tags, source/replay hashes and previous commits remain unchanged. See integrity_manifest.json for content bindings and individual artifacts for counts and limits.

LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE
FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET
EXPERIMENTAL_PROVIDER_CALLS = 0
ATTACK_EXECUTION = 0
CONTAINMENT_ACTIONS = 0
NEW_TELEMETRY_COLLECTION = 0

This was model-assisted engineering; it is not described as zero total model activity. No captured telemetry was transmitted externally.

Next direction: ADD_SOURCE_APPROPRIATE_ZEEK_DETECTION_RULES.
''')
    # Scan newly authored tracked candidates for exact captured identifiers. Values never printed.
    newpaths=[p for root in (OUT,ROOT/'src/evidence_first_soc/bounded_history') for p in root.rglob('*') if p.is_file() and '__pycache__' not in str(p)]
    newpaths += [ROOT/'scripts/phase11e_validate.py',ROOT/'scripts/phase11e_report.py',ROOT/'tests/unit/test_bounded_history.py']
    sensitive=set()
    for p in INPUT.glob('*.log'):
        for line in p.open():
            obj=json.loads(line)
            for key,value in obj.items():
                if key in ('uid','fuid','query','host','uri','server_name','subject','issuer','fingerprint','id.orig_h','id.resp_h'):
                    if isinstance(value,str) and len(value)>=6:sensitive.add(value)
    leaks=[]
    for p in newpaths:
        if p.name=='integrity_manifest.json':continue
        text=p.read_text()
        if any(v in text for v in sensitive):leaks.append(str(p.relative_to(ROOT)))
    assert not leaks, 'private identifier scan failed; values suppressed'
    historical_paths=git('ls-tree','-r','--name-only',BASE,'src','experiments/phase11b','experiments/phase11c','experiments/phase11d').splitlines()
    historical_hash=digest(canonical([(p,sha(ROOT/p)) for p in historical_paths]).encode())
    report('integrity_manifest',dict(version=VERSION,previous_head=BASE,
        branch='phase11e/bounded-whole-history-execution',historical_artifacts_and_code='UNCHANGED',
        historical_path_count=len(historical_paths),historical_path_hash=historical_hash,
        tags_unchanged=True,tags_binding=digest(baseline['tags'].encode()),custody='PASS',source_digest=a['hashes']['source'],
        test_results=tests,private_identifier_scan=dict(result='PASS',files=len(newpaths),sensitive_identifiers_checked=len(sensitive)),
        artifacts={str(p.relative_to(ROOT)):sha(p) for p in sorted(newpaths) if p.name!='integrity_manifest.json'},
        governance=GOV,final_commit_note='This manifest binds all artifacts except itself; the containing git commit binds the manifest. No self-referential commit hash.',
        raw_and_runtime_storage='data/ remains ignored; verified separately at commit staging'))
    print(json.dumps(dict(status='PASS_WITH_LIMITATIONS',tests=tests,artifacts=len(list(OUT.iterdir())),partition_invariance='PASS')))


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,default=ROOT/'data/lab_replay_work/phase11e_v2');a=p.parse_args();publish(a.work)
