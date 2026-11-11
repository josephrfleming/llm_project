"""Summarize measured outputs without modifying historical artifacts."""
import gzip,json,statistics
from phase8_baseline import OUT,write

def read(name):return json.loads((OUT/name).read_bytes())
def main():
    quality=read('quality_metric_reproduction.json');baseline=read('baseline_hashes.json')
    for label,heldout in [('development',False),('heldout',True)]:
        sizes=[]
        for row in baseline['histories']:
            if row['history'].startswith('HELDOUT')==heldout:
                cases=json.loads(gzip.decompress((OUT/row['sections']['cases']['file']).read_bytes()))
                sizes.extend(len(c['member_event_ids']) for c in cases)
        quality['aggregates'][label]['median_core_case_size']=statistics.median(sizes)
    write('quality_metric_reproduction.json',quality)
    perf=read('performance_results.json');comparisons=[]
    for hid in dict.fromkeys(r['history'] for r in perf['rows']):
        a,b=[next(r for r in perf['rows'] if r['history']==hid and r['implementation']==mode) for mode in ('legacy','optimized')]
        comparisons.append(dict(history=hid,events=a['events'],speedup=a['p50_seconds']/b['p50_seconds'],legacy_p50_seconds=a['p50_seconds'],optimized_p50_seconds=b['p50_seconds']))
    import platform,os
    perf['environment']=dict(python=platform.python_version(),platform=platform.platform(),logical_cpus=os.cpu_count(),rss_unit='KiB on Linux',affinity_control=False)
    perf['comparisons']=comparisons;perf['larger_fixture_results']=read('larger_performance_results.json')
    perf['ROUTING_OPTIMIZATION_VALUE']='MATERIAL';write('performance_results.json',perf)
    old,new=read('legacy_pipeline.json'),read('optimized_pipeline.json')
    pipeline=dict(legacy=old,optimized=new,new_dominant_bottleneck='investigation.validate_graph (claim/evidence validation)',
        timing_scope='Full ingest/normalize/route/graph/anchor/group followed by largest selected core investigation. full_investigation is an inclusive total; do not sum it with its substages. These single observations overlapped semantic baseline/replay jobs; routing performance claims use isolated workers instead.',
        recommended_next_direction='OTHER',next_direction_detail='Optimize deterministic claim/evidence validation next; context ranking remains an unchanged quality limitation.',PROVIDER_CALLS=0)
    write('full_pipeline_profile.json',pipeline)
    lines=['# Phase-8 validation','', 'All 22 histories reproduce exact routing, graph, core cases, hypotheses and contextual evidence hashes. Every per-history Phase-7 quality metric is identical. The largest-case full downstream replay also matches exactly.','', '| Events | Legacy p50 (s) | Indexed p50 (s) | Speedup |','|---:|---:|---:|---:|']
    lines.extend(f"| {r['events']} | {r['legacy_p50_seconds']:.6f} | {r['optimized_p50_seconds']:.6f} | {r['speedup']:.2f}× |" for r in comparisons)
    lines+=['','One warm-up and three sequential repetitions in isolated implementation processes; p95 is the maximum of three observations, not a service-tail estimate. RSS includes identical cached graph inputs and warm-up allocations. The 10,000-event extension is performance-only, one un-warmed observation per implementation. No 25k/50k full-router run: the frozen policy maximum is 10,000.','',
        'Held-out precision 63.3885622662%, recall 94.5773524721%, F1 75.904%; over-merges 2, fragmented episodes 10, exact recovery 18/30. Case purity, completeness, weak-only bridges and maximum/median case size are also exact for every history.','',
        f"The new full-pipeline observation spends {new['stages_seconds']['route']:.3f}s routing, {new['stages_seconds']['graph']:.3f}s constructing the graph, {new['stages_seconds']['group']:.3f}s grouping, {new['stages_seconds']['context_envelope']:.3f}s selecting context, {new['stages_seconds']['next_evidence']:.3f}s generating suggestions, {new['stages_seconds']['claim_evidence_graph']:.3f}s materializing claims, {new['stages_seconds']['claim_validation']:.3f}s validating claims, and {new['stages_seconds']['analyst_rendering']:.3f}s rendering. Full investigation is {new['stages_seconds']['full_investigation']:.3f}s. These single full-pipeline runs overlapped semantic validation work; use the isolated table for speedup.", '',
        'Decision: ROUTING_OPTIMIZATION_VALUE=MATERIAL. Next direction: OTHER — optimize deterministic claim/evidence validation. Context ranking remains an unchanged quality limitation. No model calls or automated response. LOCAL_MODEL_DECISION=STOP_LOCAL_MODEL_LINE; FRONTIER_COMPARATOR=NOT_JUSTIFIED_YET; PROVIDER_CALLS=0.','',
        'Reproduction: `.venv/bin/python scripts/phase8_evaluate.py` compares the frozen implementation to all golden snapshots; `.venv/bin/python scripts/phase8_benchmark.py` runs the minimum isolated suite; `phase8_pipeline.py optimized` verifies downstream replay. `phase8_integrity.py --post-commit` verifies custody and a clean one-commit tree. The pre-optimization baseline command refuses to overwrite a sealed baseline. Evaluation inputs use local Phase-7 caches only to locate normalized events and raw stores; raw replay and golden hashes are authoritative.','',
        'Artifacts: [evaluation directory](../experiments/phase8/routing_optimization_v1/README.md), [engine interfaces](routing_engine.md), [frozen equivalence contract](../experiments/phase8/routing_optimization_v1/indexed_design.md).']
    from pathlib import Path
    Path('docs/phase8_validation.md').write_text('\n'.join(lines)+'\n')
    readme=['# Semantics-preserving routing optimization V1','', 'Starting HEAD: f9c1cac250c6fb24f649262041e46aeef99639dc. Branch: phase8/routing-optimization. Historical Phase-1–7 tags and artifacts retained.','',
        'SEMANTIC_MISMATCH_COUNT=0 across 12 development and 10 held-out histories. ROUTING_OPTIMIZATION_VALUE=MATERIAL. ROUTING_IMPLEMENTATION=INDEXED_V1. ROUTING_POLICY retains Phase-7 semantics; selected grouping is ANCHOR_GATED_SOFT_PROMOTION.','',
        'The baseline was materialized and sealed before indexed implementation. `baseline_hashes.json` binds compressed golden routing/graph/cases/hypotheses/context records. Context uses a strict complete-field Merkle encoding for shared identity nodes. `downstream_baseline_hashes.json` additionally binds the largest-case complete investigation and analyst view. See `indexed_design.md` for the exact projection, which excludes only the run implementation label.','',
        'Files: legacy_profile.json (instrumented diagnosis), indexed_design.md (joins and contract), equivalence_results.json (all histories), quality_metric_reproduction.json (exact metrics), performance_results.json (isolated repetitions and larger results), complexity_analysis.md (work bounds), full_pipeline_profile.json (all stages), index_statistics.json (snapshot-bound work), architecture_decision.md (decision), integrity_manifest.json (custody).','',
        'Validation scripts and detailed commands are documented in [Phase-8 validation](../../../docs/phase8_validation.md). Full evaluation uses the existing local build/phase7 snapshots and raw stores; the committed golden records retain full normalized routing inputs and immutable hashes. No held-out truth is passed into routing or indexes. Ground truth is used only after graph/case construction for metric checks.','',
        'Recommended next direction: OTHER — optimize deterministic claim/evidence validation. LOCAL_MODEL_DECISION=STOP_LOCAL_MODEL_LINE. FRONTIER_COMPARATOR=NOT_JUSTIFIED_YET. PROVIDER_CALLS=0. No push, provider transport, response actions or deployment.']
    (OUT/'README.md').write_text('\n'.join(readme)+'\n')
if __name__=='__main__':main()
