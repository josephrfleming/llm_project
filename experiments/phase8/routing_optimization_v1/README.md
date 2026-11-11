# Semantics-preserving routing optimization V1

Starting HEAD: f9c1cac250c6fb24f649262041e46aeef99639dc. Branch: phase8/routing-optimization. Historical Phase-1–7 tags and artifacts retained.

SEMANTIC_MISMATCH_COUNT=0 across 12 development and 10 held-out histories. ROUTING_OPTIMIZATION_VALUE=MATERIAL. ROUTING_IMPLEMENTATION=INDEXED_V1. ROUTING_POLICY retains Phase-7 semantics; selected grouping is ANCHOR_GATED_SOFT_PROMOTION.

The baseline was materialized and sealed before indexed implementation. `baseline_hashes.json` binds compressed golden routing/graph/cases/hypotheses/context records. Context uses a strict complete-field Merkle encoding for shared identity nodes. `downstream_baseline_hashes.json` additionally binds the largest-case complete investigation and analyst view. See `indexed_design.md` for the exact projection, which excludes only the run implementation label.

Files: legacy_profile.json (instrumented diagnosis), indexed_design.md (joins and contract), equivalence_results.json (all histories), quality_metric_reproduction.json (exact metrics), performance_results.json (isolated repetitions and larger results), complexity_analysis.md (work bounds), full_pipeline_profile.json (all stages), index_statistics.json (snapshot-bound work), architecture_decision.md (decision), integrity_manifest.json (custody).

Validation scripts and detailed commands are documented in [Phase-8 validation](../../../docs/phase8_validation.md). Full evaluation uses the existing local build/phase7 snapshots and raw stores; the committed golden records retain full normalized routing inputs and immutable hashes. No held-out truth is passed into routing or indexes. Ground truth is used only after graph/case construction for metric checks.

Recommended next direction: OTHER — optimize deterministic claim/evidence validation. LOCAL_MODEL_DECISION=STOP_LOCAL_MODEL_LINE. FRONTIER_COMPARATOR=NOT_JUSTIFIED_YET. PROVIDER_CALLS=0. No push, provider transport, response actions or deployment.

Validation: 284 regression tests passed; raw/schema integrity, historical routing replay, all historical tag/artifact/source hashes, source-history hashes, exact quality and downstream replay passed. See the artifact validation_results.json and validation_logs.
