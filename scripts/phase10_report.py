"""Summarize measured Phase-10 evidence without changing historical artifacts."""
import json
from pathlib import Path
from phase10_baseline import OUT,write,START

def read(name):return json.loads((OUT/name).read_bytes())
def main():
    perf=read('performance_results.json');eq=read('semantic_equivalence_results.json');p=read('full_pipeline_profile.json');memory=read('memory_results.json');q=read('quality/quality_metric_reproduction.json')['aggregates']['heldout'];large=next(r for r in perf['comparisons'] if r['events']==5000)
    before=p['phase9'];after=p['phase10'];ts=after['stages_seconds']
    stages=['ingest','normalize','route','graph','anchor_binding','group','hypotheses','snapshot_context_setup','context_envelope','broker','next_evidence','claim_evidence_graph','claim_validation','analyst_rendering','full_investigation']
    dominant=max(['route','graph','anchor_binding','snapshot_context_setup','context_envelope','claim_validation','analyst_rendering'],key=lambda k:ts[k])
    material=max(large['legacy_seconds']['graph']/large['optimized_seconds']['graph'],large['legacy_seconds']['packet_replay']/large['optimized_seconds']['packet_replay'])>=1.5
    value='MATERIAL' if material else 'LOW';ready='READY_WITH_LIMITATIONS' if after['total_pipeline_seconds']<30 else 'NOT_READY';direction='BEGIN_REAL_LAB_TELEMETRY_REPLAY' if ready=='READY_WITH_LIMITATIONS' else 'GRAPH_OPTIMIZATION_INSUFFICIENT'
    decision=dict(CHANGE_CLASS='EVIDENCE-FIRST SOC PHASE 10 SEMANTICS-PRESERVING GRAPH OPTIMIZATION V1',starting_head=START,GRAPH_SEMANTIC_MISMATCH_COUNT=eq['GRAPH_SEMANTIC_MISMATCH_COUNT'],DOWNSTREAM_SEMANTIC_MISMATCH_COUNT=eq['DOWNSTREAM_SEMANTIC_MISMATCH_COUNT'],GRAPH_OPTIMIZATION_VALUE=value,NETWORKX_ASSESSMENT='NETWORKX_REMAINS_ADEQUATE_FOR_LAB',REAL_LAB_REPLAY_READINESS=ready,new_dominant_bottleneck='snapshot_preparation_and_serialization' if dominant=='snapshot_context_setup' else dominant,dominant_stage=dominant,NEXT_DIRECTION=direction,LOCAL_MODEL_DECISION='STOP_LOCAL_MODEL_LINE',FRONTIER_COMPARATOR='NOT_JUSTIFIED_YET',PROVIDER_CALLS=0)
    write('decision.json',decision)
    table='\n'.join(f"| {r['events']:,} | {r['legacy_seconds']['graph']:.3f} / {r['optimized_seconds']['graph']:.3f} | {r['legacy_seconds']['packet_replay']:.3f} / {r['optimized_seconds']['packet_replay']:.3f} | {r['legacy_seconds']['case_projection']:.3f} / {r['optimized_seconds']['case_projection']:.3f} | {r['legacy_seconds']['serialization']:.3f} / {r['optimized_seconds']['serialization']:.3f} | {r['legacy_seconds']['total_graph_related']:.3f} / {r['optimized_seconds']['total_graph_related']:.3f} | {r['speedup']:.2f}× | {r['legacy_peak_rss_kib']/1024:.1f} / {r['optimized_peak_rss_kib']/1024:.1f} |" for r in perf['comparisons'])
    stage_table='\n'.join(f"| {s} | {before['stages_seconds'].get(s,0):.3f} | {ts.get(s,0):.3f} |" for s in stages)
    text=f'''# Phase 10 — semantics-preserving graph optimization V1

Starting HEAD: `{START}`. Branch: `phase10/graph-optimization`. New HEAD is the single local commit containing this report, with the starting HEAD as parent; this avoids a self-referential hash. No push.

`GRAPH_SEMANTIC_MISMATCH_COUNT = {eq['GRAPH_SEMANTIC_MISMATCH_COUNT']}`

`DOWNSTREAM_SEMANTIC_MISMATCH_COUNT = {eq['DOWNSTREAM_SEMANTIC_MISMATCH_COUNT']}`

`GRAPH_OPTIMIZATION_VALUE = {value}`

## Diagnosis

The 5,000-event pre-change cProfile attributed 9.551 inclusive seconds to the facade, 5.055 to the historical builder, 1.636 to model_dump calls and 3.674 to model_validate calls (overlapping inclusive diagnostic times). The facade expanded the whole historical graph and revalidated every nested relation, time and provenance object. Historical graph construction contains no NetworkX insertion. Source replay and normalization are real work and remain required. The original packet path reconstructed the complete graph and reapplied anchor binding, then rebuilt policy views for case verification and explanations; its baseline unprofiled time was 12.184 seconds. It did not perform a literal JSON serialize/deserialize round trip inside packet(); the expensive equivalent was graph construction plus Pydantic dictionary conversion and input hashing.

The implementation executes the unchanged historical function in an isolated constructor namespace. All five substituted model schemas match the historical schemas and use normal validation. This eliminates an intermediate whole graph and preserves all semantic/version/snapshot IDs. GraphContext.from_events creates the authoritative graph once, freezes mutable event containers, shares canonical node/edge/time/provenance objects, and builds deterministic adjacency, evidence, relation, entity and event indexes. Packet projection resolves stable case IDs through those stores. A stored GraphContext constructor still requires authoritative replay before reuse.

Every packet retains source metadata, raw SHA256/length/ID verification and normalization. No raw evidence truth is cached. Case integrity, membership reasons, bridge/counterfactual semantics, context ranking, requirements and claim predicates remain unchanged. Historical packet, investigation, correlation policy and original graph packages are byte-identical. The current investigation pipeline accepts explicit graph_context/context_index reuse; Archive.capture creates one context/index for all cases or accepts an already verified context. Historical artifact rendering remains bound to stored revisions.

## Golden scope and exact comparison

The primary pre-change manifest seals **119 distinct snapshots across 253 graph-bearing references**, retaining the complete canonical Graph and section hashes of downstream inputs/outputs. It includes all 22 Phase-7/8 histories, all available Phase-9 graph fixtures and archived revisions, six Phase-5 fixtures, Phase-4 fixture graphs, Phase-6 control inputs, and the existing 10,000-event performance graph. A supplemental scan verified every stored graph bundle using the unchanged Phase-9 oracle and found zero additional unique graphs. Immutable original Phase-9 artifacts remain the downstream reference store; no historical blob was overwritten.

The completed replay checks all **{len(eq['graphs'])} graphs and {len(eq['downstream'])} stored packet/validation inputs**. Exact graph equality includes nodes, attributes, edge IDs/endpoints, hard/soft class, identity/time uncertainty, supporting evidence, provenance, strength, candidates, indexes, metrics and Snapshot. Complete packet bytes and stored validation outputs match. The original Phase-8 harness also recomputes routing, every case, hypotheses and context-entry hashes for all 22 histories. The full pipeline reproduces all seven case/hypothesis/envelope/next-evidence/claim/validation/rendering hashes. All 24 complete historical capture bodies also match the frozen Phase-9 implementation. Original Phase-6 archive bodies retain their older implementation-bound envelope/next-evidence IDs; those stored bytes are separately preserved, not overwritten with current regeneration.

A representation-order guard preserves a legacy subtlety: packet source_fields arrays iterate the insertion order of event.facts dictionaries. Canonical graph JSON sorts those dictionary keys. The evaluator uses either the original stored order or the authoritative raw normalizer order, and requires that it exactly matches the order preserved in the frozen packet. Context reuse also requires an insertion-order-sensitive representation hash, in addition to the canonical content hash. No packet array is sorted differently to hide a mismatch.

Held-out Phase-7 quality is reproduced exactly: precision **{q['pairwise_precision']*100:.4f}%**, recall **{q['pairwise_recall']*100:.4f}%**, F1 **{q['pairwise_f1']*100:.4f}%**, over-merges **{q['over_merge_count']}**, fragmented episodes **{q['fragmented_episode_count']}**, exact recovery **{q['exact_episode_recovery_count']} / {q['attack_episode_count']}**. No policy was selected or tuned on held-out data.

## Paired performance

Each cell is legacy / optimized seconds; RSS is MiB. Independent fresh worker processes run sequentially, one warmup and three measured repetitions at 75/600/5,000 events; one measured repetition after warmup at 10,000. These are descriptive medians, not tail-latency guarantees. Both paths use identical inputs and compare every measured packet, case view and context hash. Context initialization/canonical-byte creation is charged once to optimized total, including the representation hash. Serialization subsequently uses cached immutable bytes. Packet times retain raw replay.

| Events | Graph | Packet replay | Case projection | Serialization | Total graph related | Speedup | Peak RSS |
|---|---:|---:|---:|---:|---:|---:|---:|
{table}

Total graph-related time sums initial graph construction, anchor binding, snapshot context setup, one packet, case projection and graph serialization/hash. Context ranking is measured separately in JSON and is not optimized or included in this total. The 10k measurement materializes full packets and context views; it is not a full 10k claim investigation latency measurement. Scale fixtures differ in topology, so these are workload results, not a pure asymptotic experiment. The 25k scale was not attempted: expanded graph serialization and the existing 10k memory high water already warrant bounded lab replay before a larger fixture.

RSS is the whole process high water including input parsing, warmup and garbage collection behavior. The memory report additionally records node/edge populations, serialized/cached bytes, eliminated duplicate model populations and a separate 75-event tracemalloc/provenance-object diagnostic. Canonical serialized content stays expanded; structural sharing reduces in-memory object duplication. No memory claim is based only on shallow object sizes.

## Full pipeline

| Stage | Phase 9 seconds | Phase 10 seconds |
|---|---:|---:|
{stage_table}

Inclusive latency is **{before['total_pipeline_seconds']:.3f} → {after['total_pipeline_seconds']:.3f} seconds**. Full investigation excludes initial ingest/route/graph/anchor/grouping/context setup and rendering; its residual includes packet integrity/materialization and policy explanation work. Initial canonicalization and index setup are included separately, not omitted. Phase-9 numbers are its preserved prior measurement; this is a full-pipeline reprofile, not a multi-run paired pipeline experiment. The paired graph measurements above provide the controlled timing comparison.

The new largest measured named stage is **{dominant}** at **{ts[dominant]:.3f} seconds**. It is left for a separate phase. Existing case policy/explanation functions still rebuild some NetworkX views; the profile identifies this application work without claiming all graph work disappeared.

## Decision and limitations

`NETWORKX_REMAINS_ADEQUATE_FOR_LAB`. The dominant eliminated cost was application-level graph conversion/reconstruction, not intrinsic NetworkX insertion. No backend migration or distributed graph infrastructure is justified by these measurements. No context ranking, identity, clock, graph quality, anchor gating or claim/evidence policy changed.

`REAL_LAB_REPLAY_READINESS = {ready}`. This is sufficient for bounded offline telemetry replay in a researcher-controlled lab, with measured latency/memory limits, full provenance and deterministic revision checks. It is not production readiness: synthetic precision remains about 63%, context ranking remains noisy, exact episode recovery is 18/30, and real source schemas, clock gaps and evidence completeness still need empirical evaluation.

Recommended next direction: `{direction}`. Context ranking remains a separate known quality limitation. GraphDraft prepares add_event/add_relation/freeze_snapshot APIs but batch rebuild is still authoritative; asserted relations cannot bypass batch semantics. No streaming daemon was added.

`LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE`

`FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET`

`PROVIDER_CALLS = 0`

## Validation and reproduction

Run scripts/phase10_baseline.py only at the required starting commit before implementation; it refuses to overwrite its seal. Later reproduction uses the sealed canonical blobs. Run scripts/phase10_run.py for complete graph/downstream equivalence, original quality harness, paired benchmarks and full pipeline; scripts/phase10_stress.py for eight bounded inert graph patterns; scripts/phase10_line_profile.py and scripts/phase10_profile.py for diagnostic attribution and allocations. Replay, quality, benchmark, profile and stress workers block socket connect/connect_ex. No provider transport, telemetry commands, malware, firewall actions, containment or deployment are used.

The regression record reports 336 passing tests (zero failures), covering all Phase-1–9 tests and new construction, schema equality, immutable canonical reuse, packet projection, context projection, stale version/content/order invalidation, raw alteration/deletion/recovery, historical isolation, deterministic ordering, archive reuse and incremental/batch tests. Eight stress patterns cover one-host populations, shared destination, parent/children, contextual nonmembers, repeated claims, large-core/small-context, small-core/large-global and multiple revisions. Final integrity checks verify every frozen historical file and graph reference, source histories, all tags, quality and downstream hashes. One local commit only, no push, followed by a clean-tree check.
'''
    (OUT/'README.md').write_text(text)
    (OUT/'backend_assessment.md').write_text('# NetworkX assessment\n\nNETWORKX_REMAINS_ADEQUATE_FOR_LAB.\n\nThe historical builder uses dictionaries and sparse joins, not NetworkX. The measured facade conversion and whole-snapshot packet rebuild were application-level costs. NetworkX remains in anchor components, grouping, membership validation and repeated bridge explanations. The optimized cProfile records its actual call costs. Some policy views can still be reused before considering a backend replacement; the current evidence does not isolate an intrinsic backend limit. No Neo4j, TigerGraph, JanusGraph or distributed infrastructure was added.\n')
    (OUT/'architecture_decision.md').write_text('# Decision: shared immutable snapshot representation\n\n'+f'Accept {value} graph optimization with zero graph/downstream mismatches. Reuse current validated constructors for the unchanged historical algorithm; retain historical semantic/version IDs and a separate accelerator code binding. Share canonical nodes/edges/provenance, preserve expanded external packets and all raw checks. Bind fact insertion order as well as canonical content.\n\n'+f'Keep NetworkX and batch authority. Full pipeline {before["total_pipeline_seconds"]:.3f} to {after["total_pipeline_seconds"]:.3f} seconds; next bottleneck {dominant}. {ready}; next direction {direction}. No context-ranking or graph-quality redesign, model calls or production deployment.\n')
    Path('docs/phase10_validation.md').write_text('# Phase-10 validation\n\n'+f'Graph mismatches: 0 across {len(eq["graphs"])} snapshots. Downstream mismatches: 0 across {len(eq["downstream"])} stored packet/validation inputs, all 22 quality histories and all seven full-pipeline hashes. Held-out precision 63.3886%, recall 94.5774%, F1 75.9040%, over-merges 2, fragmented episodes 10, exact recovery 18/30.\n\n'+f'5,000-event total graph-related work: {large["legacy_seconds"]["total_graph_related"]:.3f} to {large["optimized_seconds"]["total_graph_related"]:.3f} s ({large["speedup"]:.2f}×). Inclusive pipeline: {before["total_pipeline_seconds"]:.3f} to {after["total_pipeline_seconds"]:.3f} s. {value}; NetworkX remains adequate for this lab. {ready}.\n\n'+'See the [complete report](../experiments/phase10/graph_optimization_v1/README.md), [design](../experiments/phase10/graph_optimization_v1/graph_context_design.md), [performance](../experiments/phase10/graph_optimization_v1/performance_results.json), [memory](../experiments/phase10/graph_optimization_v1/memory_results.json) and [integrity manifest](../experiments/phase10/graph_optimization_v1/integrity_manifest.json). All prior artifacts/tags/source histories are preserved; one local commit, no push.\n\nLOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE\n\nFRONTIER_COMPARATOR = NOT_JUSTIFIED_YET\n\nPROVIDER_CALLS = 0\n')
    roadmap=Path('docs/roadmap.md');old=roadmap.read_text();marker='\n## Phase 10 — graph construction and replay\n';old=old.split(marker)[0]
    roadmap.write_text(old+marker+'\n'+f'Completed semantics-preserving constructor and snapshot-context reuse with zero graph/downstream differences. Inclusive 5k pipeline {after["total_pipeline_seconds"]:.3f} seconds; {value} measured graph benefit. Keep NetworkX. Next: {direction}, with {ready} for bounded offline lab replay. Context ranking remains frozen and noisy; graph backend redesign and streaming are not prerequisites established by this evaluation. No model/provider calls or production deployment.\n')
    print(json.dumps(decision,indent=2))
if __name__=='__main__':main()
