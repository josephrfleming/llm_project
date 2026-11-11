"""Aggregate-only final audit; never copy source values into tracked prose."""
import json
import re
import subprocess
from pathlib import Path
from collections import Counter
from phase11b_replay import ROOT, OUT, WORK, INPUT, SOURCE, HEAD, FROZEN, COUNTS, sha, custody, report


def read(name): return json.loads((OUT/(name+'.json')).read_text())


def main():
    custody()
    norm=read('normalization_results'); compat=read('adapter_compatibility'); routing=read('routing_results')
    graph=read('graph_results'); cases=read('case_results'); context=read('context_results')
    claims=read('claim_validation_results'); nxt=read('next_evidence_results'); perf=read('performance_results')
    disclosure=read('progressive_disclosure_results'); unknown=read('unknown_field_inventory'); sigma=read('sigma_results')
    dns=read('dns_dominance_results'); temporal=read('temporal_results'); ip=read('ipv4_ipv6_results')
    routing['distribution']={k:routing['distribution'].get(k,0) for k in ['IGNORE','RETAIN','INVESTIGATE','INSUFFICIENT_EVIDENCE']}
    report('routing_results',routing)
    sigma['source_enum_distribution']={k:sigma.get('source_enum_distribution',sigma['distribution']).get(k,0) for k in ['MATCH','NO_MATCH','INDETERMINATE_MISSING_FIELD','UNSUPPORTED_RULE','MALFORMED_INPUT']}
    sigma['distribution']={('MALFORMED' if k=='MALFORMED_INPUT' else k):n for k,n in sigma['source_enum_distribution'].items()}
    report('sigma_results',sigma)
    timing=perf['stages_seconds']
    residual=timing['investigation_total']-sum(timing.get(k,0) for k in ['context_selection','next_evidence','claim_creation','claim_validation','broker_preparation'])
    assert residual>=0
    perf['investigation_packet_preparation_and_unattributed_worker_seconds']=residual
    report('performance_results',perf)
    graph['semantic_check_scope']='Typed hard/soft and epistemic separation, endpoint existence, event support, and exact source-reference consistency. Native family fallback limitations are audited separately; this is not a claim that every Zeek field is semantically interpreted.'
    graph['partial_family_fallback_observations']=compat['totals']['PARTIALLY_SUPPORTED']
    report('graph_results',graph)
    claims['support_interpretation']='SUPPORTED under frozen deterministic IR predicates and exact provenance; does not certify native Zeek-family interpretation, activity legitimacy, causality, or detection quality.'
    report('claim_validation_results',claims)
    assert norm['normalized_records']==sum(routing['distribution'].values())==routing['events']==12298
    assert cases['cases']==context['cases_evaluated']==12298
    assert graph['GRAPH_SEMANTIC_ERRORS']==0
    assert claims['referential_failures']==claims['provenance_failures']==0
    assert disclosure['RAW_TRACEABILITY_SUCCESS']==disclosure['RAW_TRACEABILITY_TOTAL']
    assert sum(compat['totals'].values())==12310
    assert compat['totals']['ACCEPTED']==11693 and compat['totals']['PARTIALLY_SUPPORTED']==605
    assert claims['cases_evaluated']==nxt['cases_evaluated']>0
    assert context['raw_reference_coverage']['entries']==context['raw_reference_coverage']['with_raw_reference']
    counts=json.loads((WORK/'aggregate.private.json').read_text())['counts']
    dns.update(dict(context_selected_by_family=context['selected_by_source_family'],context_deferred_by_family=context['deferred_by_source_family'],
        dns_context_candidate_occurrences=context['selected_by_source_family'].get('dns',0)+context['deferred_by_source_family'].get('dns',0),
        total_context_candidate_occurrences=context['selected']+context['deferred'],
        graph_density_scope='bounded snapshots only; full-capture density not measured',
        case_effect='DNS events become singleton core cases under unchanged anchor gating; destination/domain relations remain soft',
        normalization_storage_bytes_by_family={f:sum((WORK/'store/normalized'/(r['event_id']+'.json')).stat().st_size for r in json.loads((WORK/'records.json').read_text()) if r['family']==f and r['event_id']) for f in FROZEN},
        repeated_entity_creation='Domain node IDs are reused by scoped name within snapshots; destination IP identity includes time bucket. Summed snapshot counts can repeat node IDs; see graph unique counts.',
        inference='DNS supplies most input records and bytes and dominates context candidate occurrences. Exact per-family CPU/RSS causal attribution is not measured.'))
    report('dns_dominance_results',dns)
    failures={
        'UNSUPPORTED_EVENT_TYPE':compat['totals']['UNSUPPORTED_EVENT_TYPE'],
        'PARTIALLY_SUPPORTED_RECORD':compat['totals']['PARTIALLY_SUPPORTED'],
        'MISSING_REQUIRED_FIELD':sum(routing['missing_required_fields'].values()),
        'UNKNOWN_FIELD':unknown['field_occurrences'],
        'PARSER_FAILURE':compat['totals']['PARSER_ERROR'],
        'IDENTITY_UNRESOLVED':graph['unresolved_identities'],
        'CLOCK_UNRESOLVED':counts['clocks'].get('UNRESOLVED',0),
        'SIGMA_MAPPING_MISSING':sigma['distribution'].get('INDETERMINATE_MISSING_FIELD',0),
        'CASE_OVERMERGE_SUSPECTED':cases['warnings'].get('CASE_OVERMERGE_SUSPECTED',0),
        'CASE_FRAGMENTATION_SUSPECTED':cases['warnings'].get('CASE_FRAGMENTATION_SUSPECTED',0),
        'CONTEXT_EXPLOSION':cases['warnings'].get('CONTEXT_EXPLOSION',0),
        'RAW_REFERENCE_FAILURE':disclosure['reference_failures'],
        'PERFORMANCE_LIMIT':1,
        'OTHER':2,
    }
    report('failure_taxonomy',dict(counts=failures,units={
        'UNKNOWN_FIELD':'unmapped top-level field occurrences across all input records; not parse failures',
        'MISSING_REQUIRED_FIELD':'required observation field occurrences reported by router',
        'IDENTITY_UNRESOLVED':'explicit UNRESOLVED graph nodes; does not count absent host/process identities',
        'CLOCK_UNRESOLVED':'unchanged TimeEvidence.ordering_confidence; single-sensor relative order is not automatically invalid',
        'SIGMA_MAPPING_MISSING':'rule-event evaluations with missing required fields',
        'PERFORMANCE_LIMIT':'one distinct full-input capacity condition; final bounded investigation is exhaustive',
        'OTHER':'nominal capture-duration discrepancy plus unsupported raw-record byte pagination',
        'CASE_FRAGMENTATION_SUSPECTED':'mechanically flagged singleton cases, not labeled detection errors',
        'CONTEXT_EXPLOSION':'cases with more than 100 selected-plus-deferred entries within a 250-event batch'},
        additional_limitations=dict(missing_stable_host_process_identity_events=norm['normalized_records'],uid_links_available_but_unused=True,full_capture_graph='NOT_EVALUATED'),
        safe_reference_lookup='local records.json/cases.json map safe IDs to exact provenance',counts_are_not_disjoint=True,capacity_rejection_calls=dict(total=11,serial_probe_calls=3,final_worker_calls=8,distinct_capacity_conditions=1)))
    probe=json.loads((WORK/'all_case_probe/000.json').read_text())
    report('exhaustive_investigation_probe',dict(**probe,scope='First chronological 250 supported records; all 250 cases investigated before interruption of later work',
        status='ONE_BATCH_COMPLETED_LATER_WORK_INTERRUPTED',totals_in_primary_reports=False,
        aborted_log_sha256=sha((WORK/'aborted_all_case_replay.log').read_bytes()),
        missing_artifacts='Probe case-level counters were not checkpointed; no probe claim totals are inferred. A sampled serial probe was also curtailed before final exhaustive concurrent evaluation.',
        instrumentation_restart='A second early run was stopped to remove nested double timing of context selection; final performance results exclude both interrupted attempts'))
    assumptions=[
        ('Supported event-family diversity','Fixtures encode supported family cues','Native conn/dns accepted; files/HTTP/SSL/QUIC/ntp/weird generic fallbacks and 12 unknown records','PARTIAL','Family-specific meaning remains unmapped; add explicit family ingestion/mappings in a separate phase'),
        ('Field completeness','Fixture fields satisfy intended predicates','1259 network IR observations lack process image; no host/process observations','PARTIAL','Sigma indeterminate is retained; do not infer negative detections'),
        ('Unknown-field prevalence','Designed fixture subset','Every real source object has unmapped fields','PARTIAL','Raw preservation works; mapped facts underrepresent available evidence'),
        ('IPv4/IPv6 balance','Simpler fixture address mix','IPv6 endpoint occurrences exceed IPv4; all mapped endpoint values round-trip','PARTIAL','IPv6 retained; source-address graph entities absent for both versions'),
        ('Source identity availability','Machine/process identifiers intentionally supplied','UID retained, no stable host/process entities','PARTIAL','Sensor address identity does not establish endpoint ownership'),
        ('Zeek UID linkage','Cross-event anchors supplied through supported identity types','551 cross-family UID groups available, no graph UID relations','FAILS','Available source associations remain unused; singleton fragmentation warning'),
        ('Temporal assumptions','Controlled offsets and ordering cases','One sensor; file-order reversals; fractional times under one-second graph defaults; 53.5-minute span conflicts with label','PARTIAL','Retain clock safeguards and investigate acquisition duration before campaign'),
        ('Event-volume distribution','Designed mixes within routing limit','12298 supported records exceed 10000-event maximum','FAILS','Global routing rejected; only nonoverlapping bounded snapshots evaluated'),
        ('DNS dominance','Mixed synthetic histories','89.7 percent of real records are DNS','PARTIAL','Context workload dominated by repeated network/domain observations'),
        ('Graph density','Indexed sparse edges under fixture mixtures','Observed bounded soft relations; full-capture density unmeasured','PARTIAL','Do not extrapolate bounded graph density to full capture'),
        ('Case-size distribution','Synthetic exact anchors allow multi-event cases','All bounded core cases are singleton','PARTIAL','No incident truth; missing UID use and partitioning limit conclusions'),
        ('Context volume','Synthetic representative investigations','All bounded cases measured; selected context bounded but deferred candidates can be large','PARTIAL','Deferred detail still costs context construction and validation work'),
        ('Provenance/raw retrieval','Exact byte and reference invariants','Every supported record traced to replay and authoritative bytes; all sampled disclosure checks succeed','HOLDS','Local custody survives native output'),
        ('Performance','Snapshot preparation dominates a single-case synthetic workload','Context and per-case validation dominate broader real workload','PARTIAL','No regression claim; complete-source routing capacity and exhaustive investigation remain bounded'),
        ('Typed graph semantics','Hard/soft and observation/hypothesis separation tested','Zero measured graph semantic errors','HOLDS','Retain epistemic safeguards'),
        ('Detection efficacy','Synthetic engineering labels only','Unlabeled background capture','NOT_TESTED','Precision/recall/F1 and benignness cannot be estimated'),
    ]
    table='| Assumption | Synthetic behavior | Real Zeek behavior | Status | Architectural consequence |\n|---|---|---|---|---|\n'
    table+='\n'.join('| '+' | '.join(row)+' |' for row in assumptions)+'\n'
    (OUT/'synthetic_vs_real_assumptions.md').write_text('# Synthetic versus real assumptions\n\n'+table)
    decision=dict(REAL_LAB_REPLAY='PASS_WITH_MATERIAL_LIMITATIONS',REAL_LAB_DATA='UNLABELED_BACKGROUND',
        CONTROLLED_CAMPAIGN_READINESS='READY_WITH_LIMITATIONS',NEXT_DIRECTION='ADD_ZEEK_EVENT_MAPPINGS',
        LOCAL_MODEL_DECISION='STOP_LOCAL_MODEL_LINE',FRONTIER_COMPARATOR='NOT_JUSTIFIED_YET',
        PROVIDER_CALLS=0,ATTACK_EXECUTION=0,CONTAINMENT_ACTIONS=0,
        justification='Every supported record traversed bounded normalization/routing/graph/grouping/context; every bounded case completed next-evidence and indexed claim validation with intact provenance. This is exhaustive within the bounded snapshots, not a global capture replay.',
        limitations=['full-input router capacity rejection','cross-batch relationships unevaluated','files and other families collapse to generic network observations','UID associations unused','source IP graph entities absent','no raw-record byte pagination','nominal capture duration discrepancy','unlabeled data cannot validate detection quality'],
        readiness_scope='Infrastructure supports a later separately authorized bounded labeled collection; repair family interpretation and resolve acquisition duration before a broad campaign. No campaign is authorized or executed here.')
    report('architecture_decision',decision)
    (OUT/'architecture_decision.md').write_text('# Phase-11B decision\n\n**REAL_LAB_REPLAY = PASS_WITH_MATERIAL_LIMITATIONS.**\n\n'+decision['justification']+'\n\nThe pass criterion is successful bounded traversal of a meaningful genuine subset with intact custody. Full-capture single-snapshot support is explicitly unestablished; all bounded cases were investigated. Input hashing, JSON validation, normalization and bounded routing/graph/grouping/context cover all 12,310 source records or all 12,298 recognized observations as applicable.\n\n**Next direction: ADD_ZEEK_EVENT_MAPPINGS.** Native family cues and existing UID evidence deserve a separately frozen extension; the present adapter and policies remain unchanged. Case singleton counts and Sigma missing-field results expose representational limitations, not maliciousness or benignness.\n\n**CONTROLLED_CAMPAIGN_READINESS = READY_WITH_LIMITATIONS.** '+decision['readiness_scope']+'\n\nThe local-model line remains stopped and a frontier comparator is not justified. Provider calls, attack execution and containment actions are all zero.\n')
    summary=dict(change_class='EVIDENCE-FIRST SOC PHASE 11B — ZEEK REAL-LAB TELEMETRY REPLAY V1',
        previous_HEAD=HEAD,STARTING_HEAD=HEAD,new_HEAD='the sole Phase-11B commit containing this report; resolved externally to avoid a self-referential commit hash',branch='phase11b/zeek-real-lab-replay',phase11a_anchor=HEAD,
        custody=read('input_custody'),decision=decision,compatibility=compat['totals'],initial_by_family=compat['by_family'],
        normalization=norm,routing=routing['distribution'],sigma=sigma['distribution'],graph=graph,cases=cases,context=context,
        disclosure=disclosure,next_evidence=nxt,claims=claims,performance=perf,
        CLOCK_ASSUMPTION_STATUS=temporal['CLOCK_ASSUMPTION_STATUS'],dns=dns,
        synthetic_vs_real={s:[a for a,_,_,state,_ in assumptions if state==s] for s in ['HOLDS','PARTIAL','FAILS','NOT_TESTED']},
        validation=dict(complete_project_test_count=int(re.search(r'(\d+) passed',(WORK/'regressions.txt').read_text()).group(1)),test_result='PASS',
            historical_tags_changed=False,raw_telemetry_tracked=False,postcommit_working_tree='verified externally after the sole commit; see final response',integrity_details='integrity_manifest.json'))
    report('final_report',summary)
    text=f'''# Phase 11B — Zeek real-lab telemetry replay V1

**PASS_WITH_MATERIAL_LIMITATIONS.** All 12,310 source records pass strict JSON-object parsing and frozen SHA256 verification. All 12,298 recognized observations traverse unchanged deterministic processing through context selection in {routing['batches']} chronological batches of at most 250 records. Next-evidence and Phase-9 INDEXED_V1 claim validation complete for all {claims['cases_evaluated']} bounded cases, scheduled across eight local worker processes. All {cases['cases']} bounded cases are singleton.

The full 12,298-event INDEXED_V1 routing call was actually attempted and rejected by its frozen 10,000-event capacity. Batching is an explicit evaluation boundary: no source records or DNS records were dropped, sampled, aggregated or deduplicated, but cross-batch routing, graph, UID linkage and context effects are not evaluated. The full corpus did not traverse a single global snapshot. The earlier sampled investigation probe was superseded by exhaustive evaluation of every bounded case; its measurements are excluded from primary totals.

Initial compatibility was measured before any downstream processing. The byte-preserved `initial_real_zeek_compatibility.json` contains an audit-classifier error: 22 files-family records were called accepted even though their actual output was network_connection. `initial_real_zeek_compatibility_corrected.json` and `adapter_compatibility.json` explicitly correct them to partial, binding the original artifact hash. No source bytes, adapter outputs or system semantics changed. The corrected totals are **11,693 accepted, 605 partial, 12 unsupported, zero malformed/parser errors**. The replay harness now uses actual expected family-to-IR type checks.

The meaningful limitations include generic fallback for files, HTTP, TLS, QUIC, NTP and some weird records; unused Zeek UID associations; no host/process observations; no source-address graph entity mapping; and absent raw-record byte pagination. Existing history reference-list pagination was exercised with exact reconstruction and stale-cursor rejection. Tracked field inventories contain source keys and aggregate counts only. Detailed custody, exact records, normalized objects, per-case IDs, and rendered Levels 0–5 material remain in ignored `data/lab_replay_work/phase11b_v1/`.

The source timestamp span is {temporal['total_span_seconds']:.3f} seconds, which conflicts with the 20-minute dataset label. This does not change the matched record counts or content hashes. One-sensor clock safeguards are preserved; no cross-sensor offset was invented. The deliberately granted read-only named-user ACL changed access metadata. **Content bytes are verified unchanged; metadata is not claimed unchanged.**

Graph semantic errors: {graph['GRAPH_SEMANTIC_ERRORS']}. Raw traceability: {disclosure['all_normalized_traceability_success']}/{disclosure['all_normalized_traceability_total']} supported records; sampled broker raw traversals {disclosure['RAW_TRACEABILITY_SUCCESS']}/{disclosure['RAW_TRACEABILITY_TOTAL']}. IPv6 fact values and destination graph identities were checked without conversion to IPv4. A source-address value retained in IR is not evidence of a graph identity or endpoint ownership.

Context: {context['selected']} selected and {context['deferred']} deferred occurrences; these are case-event occurrences, not extra evidence records. Claim validation: {claims['claims']} typed claims in all {claims['cases_evaluated']} bounded cases, with zero measured referential/provenance failures. Claims for contextual/deferred observations can recur across cases. DNS contributes {dns['record_fraction']:.2%} of records and {dns['raw_byte_fraction']:.2%} of raw bytes. Exact DNS-only CPU and memory attribution is unmeasured.

Total measured prepare-stage plus replay time: {perf['total_measured_seconds']:.3f} seconds; {perf['events_per_second']:.3f} supported events/sec; maximum single-worker peak RSS {perf['peak_rss_kib']} KiB (not combined simultaneous RSS). Snapshot preparation is {perf['snapshot_preparation_classification']}. Stage intervals are summed across concurrent workers; nested stages must not be added to one another or interpreted as total elapsed time. The original exhaustive first-batch probe is reported separately; its aborted later work and the timing-instrumentation restart are excluded from primary timing totals. No architecture optimization was performed.

**Next direction: ADD_ZEEK_EVENT_MAPPINGS. CONTROLLED_CAMPAIGN_READINESS = READY_WITH_LIMITATIONS.** This is readiness for later separately authorized bounded work, not campaign execution. Unlabeled background is never assigned benign truth. No precision, recall, F1, false-positive rate or analyst-usefulness score is inferred.

The earlier smoke capture and empty Snort capture are excluded. Snort remains a complementary IDS alert source; its successful 148,166-packet capture with zero alerts is insufficient general telemetry. LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE. FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET. PROVIDER_CALLS = ATTACK_EXECUTION = CONTAINMENT_ACTIONS = 0.

Execution record: `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python scripts/phase11b_replay.py prepare` ran once before the explicit audit-classifier correction. The final exhaustive evaluation used `scripts/phase11b_parallel.py`; `scripts/phase11b_supplement.py`, `scripts/phase11b_pagination.py`, `scripts/phase11b_report.py`, and `scripts/phase11b_integrity.py` build and verify the aggregate audit. Preparation and worker-log creation deliberately refuse overwrite. These scripts describe this fixed audit, not a general resume service. An independent rerun requires isolated derivative output directories while preserving source paths and the private Store's original ingest timestamps for identical downstream bindings. The original classifier error, interrupted probes and regression log are historical audit inputs, not regenerated by a clean run. Raw/event IDs remain path/offset/content bound; fresh ingest timestamps change event contents and candidate/snapshot IDs. No raw values need to leave the machine.

See `final_report.json` for machine-readable required fields and `integrity_manifest.json` for original-file, tag, test, custody and privacy verification. Commit identity is obtained from Git rather than embedded recursively in its own contents. No push.
'''
    (OUT/'README.md').write_text(text)


if __name__=='__main__': main()
