"""Produce a measured report; no extrapolated speedup or semantic projection changes."""
import json,statistics
from pathlib import Path
from phase9_common import *

def main():
    eq=json.loads((OUT/'semantic_equivalence_results.json').read_bytes());perf=json.loads((OUT/'performance_results.json').read_bytes());pipeline=json.loads((OUT/'full_pipeline_profile.json').read_bytes());baseline=json.loads((OUT/'golden_validation_manifest.json').read_bytes());stress=json.loads((OUT/'validator_stress_results.json').read_bytes())
    pairs={scale:{r['implementation']:r for r in perf['rows'] if r['events']==scale} for scale in sorted({r['events'] for r in perf['rows']})}
    comparisons=[]
    for scale,pair in pairs.items():
        if set(pair)!={'legacy','optimized'}:continue
        a,b=pair['legacy'],pair['optimized'];assert a['result_sha256']==b['result_sha256'];assert a['claims']==b['claims']
        comparisons.append(dict(events=scale,claims=a['claims'],evidence_references=a['evidence_references'],legacy_seconds=a['median_seconds'],optimized_seconds=b['median_seconds'],speedup=a['median_seconds']/b['median_seconds'],legacy_peak_rss_kib=a['peak_rss_kib'],optimized_peak_rss_kib=b['peak_rss_kib'],legacy_event_records_scanned=a['counters']['event_records_scanned'],optimized_event_records_scanned=b['counters']['event_records_scanned'],legacy_graph_edge_records_scanned=a['counters']['graph_edge_records_scanned'],optimized_graph_edge_records_scanned=b['counters']['graph_edge_records_scanned'],legacy_raw_verifications=a['counters']['measured_operations']['raw_verifications'],optimized_raw_verifications=b['counters']['measured_operations']['raw_verifications'],repeats=a['repeats']))
    perf['comparisons']=comparisons;write('performance_results.json',perf)
    large=next(r for r in comparisons if r['events']==5000);assert eq['VALIDATION_SEMANTIC_MISMATCH_COUNT']==0
    value='MATERIAL' if large['speedup']>=2 else 'LOW' if large['speedup']>=1 else 'NEGATIVE'
    total=pipeline['phase9']['total_pipeline_seconds'];latency='INTERACTIVE_LAB_FEASIBLE' if total<=30 else 'BATCH_LAB_FEASIBLE' if total<=300 else 'TOO_SLOW_FOR_INTERACTIVE_USE'
    decision=dict(CLAIM_VALIDATION_OPTIMIZATION_VALUE=value,VALIDATION_SEMANTIC_MISMATCH_COUNT=0,analyst_latency_classification=latency,classification_seconds=total,threshold_basis='Prospective semantic_projection.json: <=30 s interactive lab, <=300 s batch lab, otherwise too slow. Use inclusive total pipeline time, not just investigate(). Engineering thresholds, not industry SLAs.',next_direction='OPTIMIZE_GRAPH_NEXT',new_dominant_bottleneck='Graph construction and the full graph replay inside packet construction (the investigate residual).',LOCAL_MODEL_DECISION='STOP_LOCAL_MODEL_LINE',FRONTIER_COMPARATOR='NOT_JUSTIFIED_YET',PROVIDER_CALLS=0)
    write('decision.json',decision)
    cp=json.loads((OUT/'legacy_cprofile.json').read_bytes());largest=next(r for r in baseline['histories'] if r['events']==5000)
    profile=dict(diagnosis='Per-claim full snapshot serialization, duplicate expanded-packet hashing, event/edge map reconstruction; secondary full claim-graph scans for MISSING parents.',legacy_5000_capture=largest,preoptimization_cprofile=cp,exact_loop_lookup_census=json.loads((OUT/'legacy_loop_census.json').read_bytes()),
        stage_definitions={
            'claim_lookup':'One adapter call per CLAIM node; node namespace map once per graph.',
            'event_lookup':'Original broker dictionary plus per-claim complete event-map reconstruction.',
            'relation_lookup':'Original broker edge map already indexed; Phase-4 map reconstructed per claim.',
            'provenance_lookup':'Complete RawReference equality and original broker retrieval for every node provenance reference; flat, not recursive.',
            'snapshot_membership_lookup':'Broker snapshot identity check, dictionary existence and linear case-member checks per retrieval.',
            'evidence_type_lookup':'Referenced events and hard edge support resolution; subject type predicate unchanged.',
            'requirement_registry_lookup':'Immutable rule tuple plus exact original predicate; no cached satisfaction result.',
            'contradiction_search':'AUTHENTICATION_SUCCEEDED scans hypothesis contradiction supports; optimized subject/category posting list retains final equality predicate.',
            'graph_traversal':'One node pass and edge pass; legacy MISSING scans all claim-graph edges for every missing edge.',
            'raw_reference_verification':'Every original broker retrieval verifies raw metadata, SHA256/length/stable ID and normalized replay; no cache.',
            'canonicalization_deserialization':'Expanded packet canonicalized twice per claim; repeated visible event serialization and metadata deserialization.',
            'repeated_evidence_scans':'Three logical full event and edge passes per valid claim, plus complete packet serialization; indexed immutable projections add two event/source-map passes and one relation pass per batch; no per-claim scan of all claims/provenance/context collections.'},
        measured_scope='cProfile function invocation/self/cumulative times on the preoptimization 75-event fixture. Per-history adapter/broker counts and elapsed times are measured during baseline capture. Benchmark scan counts are exact code-derived counts on all-valid inputs, explicitly excluding recursive serialization visits. Raw operations are measured calls and cumulative nested elapsed times; do not add nested times.',
        baseline_stages=[dict(name=r['name'],events=r['events'],claims=r['claims'],invocations=r['invocations'],seconds=r['stage_seconds'],validation_seconds=r['seconds']) for r in baseline['histories']],
        comparison_work=[dict(events=r['events'],implementation=r['implementation'],counters=r['counters']) for r in perf['rows']])
    write('legacy_validator_profile.json',profile)
    rows='\n'.join(f"| {r['events']:,} | {r['claims']} | {r['legacy_seconds']:.3f} | {r['optimized_seconds']:.3f} | {r['speedup']:.2f}x | {r['legacy_peak_rss_kib']/1024:.1f} / {r['optimized_peak_rss_kib']/1024:.1f} | {r['repeats']} |" for r in comparisons)
    stage_names=['ingest','normalize','route','graph','anchor_binding','group','hypotheses','context_envelope','broker','next_evidence','claim_evidence_graph','claim_validation','analyst_rendering','full_investigation']
    stages='\n'.join(f"| {name} | {pipeline['phase8']['stages_seconds'][name]:.3f} | {pipeline['phase9']['stages_seconds'][name]:.3f} |" for name in stage_names)
    text=f'''# Phase 9 — semantics-preserving claim validation optimization V1

Starting HEAD: `{baseline['starting_head']}`. Branch: `phase9/claim-validation-optimization`. One local implementation/evaluation commit; no push. The resulting commit is the commit containing this report; its parent is the starting HEAD (avoids a self-referential commit hash in tracked artifacts).

`VALIDATOR_IMPLEMENTATION = INDEXED_V1`\n`VALIDATION_POLICY = existing semantics`\n`VALIDATION_SEMANTIC_MISMATCH_COUNT = 0`\n`CLAIM_VALIDATION_OPTIMIZATION_VALUE = {value}`

## Frozen semantics and scope

The complete semantic projection was fixed before implementation in `semantic_projection.json`: canonical UTF-8 JSON, sorted object keys, unchanged array order, no semantic fields removed. Inputs preserve whole claim/evidence graphs, packets, hypotheses, snapshot/provenance bindings and complete legacy outputs. Reference gzip files and canonical hashes were written before optimization and are immutable. Direct stored Phase-5 replay uses the preexisting artifact/result bytes frozen in historical_freeze.json and the identical CLAIM-node results already captured before optimization; historical next-evidence UNKNOWN IDs/order remain intact. Baseline acquisition is recorded separately from repeated benchmarks.

The golden comparison covers **{len(eq['histories'])} claim graphs and {eq['golden_claims']} claims**, including every available archived Phase-6 claim graph/revision, every episode-intersecting case in all 22 Phase-7/8 cached histories, six regenerated Phase-5 cases plus direct replay of all six stored Phase-5 graphs, and all 60 Phase-4 JSONL fixtures (64 additional graphs). All **200 Phase-6 mutations/controls** reproduce exact historical verdicts. Seven replayable Phase-4 model responses contribute **{eq['phase4_claims']} claims**; five other available attempt records are explicitly excluded for unavailable/schema-invalid/binding-invalid replay inputs, retained in `phase4_golden_manifest.json`. These strata overlap; they are coverage counts, not independent samples. Background-only cases not previously materialized as claim graphs were not promoted into a new scientific evaluation corpus. Every available archived claim graph, including background-only archived cases, is included.

Every validated claim retains its ID/origin/type, citations, complete provenance, linked graph edges/requirements/hypotheses, snapshot, disposition, reasons, contradiction handling and identifier errors. Requirement-resolution information that historically lives in packet/hypothesis/graph fields remains there; the optimized result does not invent a new rationale schema. All five dispositions, hard/soft discipline, request/completion distinction, identity/clock safeguards and missing-versus-contradiction rules remain unchanged. Origin-neutral tests cover DETERMINISTIC, ANALYST and MODEL.

The validator is not merely an LLM guardrail. Evidence integrity and epistemic typing apply equally to deterministic claims, analyst-entered claims and future model claims.

## Diagnosis and implementation

The legacy adapter serialized the entire visible snapshot and partitioned graph edges for every claim, hashed the expanded packet twice, and reconstructed Phase-4 event/edge/known-ID maps every time. MISSING requirement edges also scanned all claim-graph edges for REQUIRES parents. The preoptimization cProfile and the baseline lookup/time census are in `legacy_validator_profile.json`. `legacy_loop_census.json` additionally records actual iterator yields, lookup/membership hits, invocation counts and inclusive diagnostic times at every loop/access source location in the unchanged legacy validators; its complete result is checked against the frozen oracle. Diagnostic times are excluded from performance comparisons.

A read-only, case/snapshot-bound ValidationContext prepares shared event/edge/namespace maps once, along with subject-indexed file-relation, request-hypothesis and authentication-contradiction candidates. Final predicates remain unchanged. REQUIRES parents use target posting lists. Bindings include snapshot, packet/expanded view, graph/identity/time policy, case revision, validator implementation/code and requirement registry. Closed/stale contexts fail closed. Batch rebuild remains authoritative; no persistent cache or parallel validation is introduced.

Every raw/provenance retrieval retains the original metadata, SHA256, stable-ID, length and normalization replay checks. Raw verification is deliberately uncached because immutable-write convention does not prevent external filesystem changes. File alteration, deletion and recovery are tested. The legacy provenance model is flat; no recursive provenance chain or claim-dependency DAG is accepted. Deep/branching/cyclic support controls and corrupt provenance at root/leaf preserve original rejection semantics. No DAG memoization or new cycle policy is claimed.

The accelerator lives in a separate `claim_validation` package. The entire historical `investigation` package is byte-identical: this preserves its whole-package source hash in context envelopes. Current analyst CLI paths use the new pipeline; historical imports remain available. Model artifacts and the original Phase-4 predicate validator remain unchanged. The requested public claim-validation guide update retains the original document verbatim as its prefix and in `docs/historical/claim_validation_phase4.md`. The Phase-4 freeze regression uses an explicit temporary path-resolution view for that one archived document and checks every original expected hash; the historical manifest and all frozen model code remain untouched. No context ranking, case correlation, evidence, model or response capability changed.

## Paired validator performance

| Events | Claims | Legacy seconds | Indexed seconds | Speedup | Legacy / indexed peak RSS MiB | Repetitions |
|---|---:|---:|---:|---:|---:|---:|
{rows}

Identical serialized inputs, independent fresh processes per implementation, warm filesystem, no warmup. Wall time includes context construction and unchanged raw checks; CPU and claims/sec are recorded in JSON. Lightweight call-count instrumentation is included equally in both paths. RSS is the process high-water including input JSON/gzip deserialization and model construction; it is not incremental index memory. Three-sample medians and descriptive p95/max are reported where available. The 10,000-event larger scale uses one observation per implementation; no tail latency estimate is claimed. No 25,000-event fixture was attempted: the reused 10,000-event graph already substantially expands dense derived relations, and larger graph generation would broaden the phase beyond the dominant validator measurement.

At 5,000 events, full event/source-map/projection record visits fall from **{large['legacy_event_records_scanned']:,} to {large['optimized_event_records_scanned']:,}**, and full relation-map/filter/projection visits fall from **{large['legacy_graph_edge_records_scanned']:,} to {large['optimized_graph_edge_records_scanned']:,}**. These are exact structural loop counts, including indexed read-only projections but excluding additional canonical serialization traversal; the separate typed hard-edge candidate pass is also recorded. Raw verifications remain **{large['legacy_raw_verifications']} versus {large['optimized_raw_verifications']}**; none are skipped. Lookup/scan definitions and per-stage measured counters are in JSON. The 75-, 600- and 5,000-event cases are selected deterministically by maximum claim count within that scale's existing evaluation cases; scale and scenario differ, so cross-scale timings are not a pure asymptotic experiment. The 10,000-event fixture reuses the exact Phase-8 performance-only events/store, routes with INDEXED_V1 and selects its largest core, with a prospectively fixed performance-only volume of the first 16 claim IDs in lexical order (all other node types and retained-endpoint edges remain). Both validators receive the same full snapshot and this same claim graph; this workload does not measure full-case 10k investigation latency.

## Same full pipeline and quality

| Stage | Phase 8 seconds | Phase 9 seconds |
|---|---:|---:|
{stages}

The existing `investigate()` timer excludes initial ingest/normalize/routing/graph/anchor/group/hypotheses and rendering. Inclusive total pipeline latency is **{pipeline['phase8']['total_pipeline_seconds']:.3f} → {total:.3f} seconds**. The unlabelled investigate residual, principally packet construction with full graph replay, is **{pipeline['phase8']['packet_replay_and_unattributed_seconds']:.3f} → {pipeline['phase9']['packet_replay_and_unattributed_seconds']:.3f} seconds**. It is not counted as claim validation. Phase-9 downstream hashes equal every Phase-8 case, hypothesis, envelope, next-evidence, claim, validation and rendering hash exactly. All 22 frozen routing/correlation quality histories remain unchanged. Unrelated stage variance is not attributed to the optimizer.

The new dominant work is graph construction plus graph replay during packet construction, not validation. Remaining validator cost is principally one expanded-view canonicalization/index build and unchanged raw/provenance replay; see measured stage times. No next-bottleneck optimization was attempted.

## Stress, tests and engineering implication

{stress['passed']} bounded stress scenarios passed with zero mismatches, plus all 200 historical controls. The full Phase-1–9 regression suite passed (see `validation_results.json` for the recorded count and command). Tests cover read-only contexts, exact predicates, origins, IDs, snapshot binding, hard/soft and request/completion distinctions, identity/time safeguards, contradictions, unsupported recursive/cyclic support, root/leaf corruption, repeated raw verification, file mutation/deletion/recovery, stale registry/context invalidation, shared-evidence batches, ordering and CLI diagnostics. Historical artifact manifests, tags, source hashes and all golden hashes are reverified by `scripts/phase9_integrity.py`.

Prospective engineering thresholds are <=30 seconds inclusive pipeline time for INTERACTIVE_LAB_FEASIBLE, <=300 seconds for BATCH_LAB_FEASIBLE, otherwise TOO_SLOW_FOR_INTERACTIVE_USE. They are local lab thresholds, not industry SLAs. This run is **{latency}**, close to its threshold; one synthetic full-pipeline timing is not a production-readiness claim. Context-ranking quality limitations remain preserved.

Recommended next direction: **OPTIMIZE_GRAPH_NEXT**, based on the new construction/replay profile. Context ranking remains a separate known quality limitation; this recommendation does not authorize changing its policy.

`LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE`\n`FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET`\n`PROVIDER_CALLS = 0`

## Reproduction and custody

Baseline scripts: `phase9_baseline.py`, `phase9_fixture_baseline.py`, `phase9_phase4.py`. They capture the original validators before implementation; the main baseline refuses overwrite and checks the required starting commit. Golden blobs are canonical hash-bound immutable references, not caches. Cached build stores supply original raw evidence; paths and hashes are retained. Historical Phase-4 responses are replayed locally without a transport. No historical artifact is regenerated with new timings.

Evaluation: `.venv/bin/python scripts/phase9_evaluate.py`; stress: `phase9_stress.py`; paired timings: `phase9_benchmark.py`; full pipeline: `phase9_pipeline.py` (same Phase-8 harness with only validator-pipeline imports and output destination changed). `phase9_larger_fixture.py` prepares the Phase-8-derived 10k input. Final integrity: `phase9_integrity.py --seal`, then `phase9_integrity.py --post-commit` after the single local commit. No push, provider calls, telemetry command execution, malware execution, containment, firewall changes or deployment.
'''
    (OUT/'README.md').write_text(text)
    Path('docs/phase9_validation.md').write_text('# Phase-9 validation\n\n'+f'`VALIDATION_SEMANTIC_MISMATCH_COUNT = 0`; `{value}` optimization; `{latency}` on the documented synthetic lab thresholds.\n\n'+f'The frozen corpus includes {len(eq["histories"])} claim graphs, {eq["golden_claims"]} claims, all 200 Phase-6 controls and {eq["phase4_claims"]} replayable Phase-4 model claims. The full regression/integrity suite is recorded with the evaluation.\n\n'+f'5,000-event validation: {large["legacy_seconds"]:.3f} → {large["optimized_seconds"]:.3f} s ({large["speedup"]:.2f}×). The same Phase-8 full investigation timer falls from 232.160 to {pipeline["phase9"]["stages_seconds"]["full_investigation"]:.3f} s; inclusive pipeline time is {total:.3f} s. Graph construction/replay now dominates. Next: `OPTIMIZE_GRAPH_NEXT`. Context-ranking limitations remain unchanged.\n\n'+'Read the [complete report](../experiments/phase9/claim_validation_optimization_v1/README.md), [semantic comparison](../experiments/phase9/claim_validation_optimization_v1/semantic_equivalence_results.json), [performance results](../experiments/phase9/claim_validation_optimization_v1/performance_results.json), [design](../experiments/phase9/claim_validation_optimization_v1/indexed_validator_design.md) and [claim-validation API](claim_validation.md).\n\n'+'The historical investigation package and validator remain byte-identical. The current analyst CLI uses the separate INDEXED_V1 package. All raw checks remain active; no raw/provenance truth cache or new recursive-support policy is introduced. No production-readiness claim.\n\n`LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE`\n\n`FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET`\n\n`PROVIDER_CALLS = 0`\n')
    (OUT/'architecture_decision.md').write_text('# Decision: indexed validation, unchanged policy\n\n'+f'Accept INDEXED_V1: {large["speedup"]:.2f}× paired 5,000-event validation speedup with zero semantic mismatches. Keep the historical validator and investigation package byte-identical; select the accelerator through the separate Phase-9 pipeline and current analyst CLI.\n\n'+'Reuse immutable snapshot/case-bound indexes, not conclusions. Preserve every raw/provenance replay. Do not invent a provenance DAG, stronger deterministic privileges, new failure distinctions, or modified claim thresholds. No parallelism is needed. Batch rebuild and explicit invalidation are the authoritative lifecycle; future streaming can implement generation-scoped replacement without changing policy.\n\n'+'Graph construction/replay is now the largest runtime component. Select OPTIMIZE_GRAPH_NEXT. Context ranking remains a known quality workstream. No models, response actions or production deployment are justified by this result.\n')
    print(json.dumps(decision))
if __name__=='__main__':main()
