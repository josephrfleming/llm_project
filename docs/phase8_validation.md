# Phase-8 validation

All 22 histories reproduce exact routing, graph, core cases, hypotheses and contextual evidence hashes. Every per-history Phase-7 quality metric is identical. The largest-case full downstream replay also matches exactly.

| Events | Legacy p50 (s) | Indexed p50 (s) | Speedup |
|---:|---:|---:|---:|
| 75 | 0.046733 | 0.038950 | 1.20× |
| 600 | 0.855631 | 0.375907 | 2.28× |
| 5000 | 44.133331 | 4.041983 | 10.92× |

One warm-up and three sequential repetitions in isolated implementation processes; p95 is the maximum of three observations, not a service-tail estimate. RSS includes identical cached graph inputs and warm-up allocations. The 10,000-event extension is performance-only, one un-warmed observation per implementation. No 25k/50k full-router run: the frozen policy maximum is 10,000.

Held-out precision 63.3885622662%, recall 94.5773524721%, F1 75.904%; over-merges 2, fragmented episodes 10, exact recovery 18/30. Case purity, completeness, weak-only bridges and maximum/median case size are also exact for every history.

The new full-pipeline observation spends 3.409s routing, 8.126s constructing the graph, 0.389s grouping, 1.086s selecting context, 0.033s generating suggestions, 0.008s materializing claims, 220.280s validating claims, and 0.230s rendering. Full investigation is 232.160s. These single full-pipeline runs overlapped semantic validation work; use the isolated table for speedup.

Decision: ROUTING_OPTIMIZATION_VALUE=MATERIAL. Next direction: OTHER — optimize deterministic claim/evidence validation. Context ranking remains an unchanged quality limitation. No model calls or automated response. LOCAL_MODEL_DECISION=STOP_LOCAL_MODEL_LINE; FRONTIER_COMPARATOR=NOT_JUSTIFIED_YET; PROVIDER_CALLS=0.

Reproduction: `.venv/bin/python scripts/phase8_evaluate.py` compares the frozen implementation to all golden snapshots; `.venv/bin/python scripts/phase8_benchmark.py` runs the minimum isolated suite; `phase8_pipeline.py optimized` verifies downstream replay. `phase8_integrity.py --post-commit` verifies custody and a clean one-commit tree. The pre-optimization baseline command refuses to overwrite a sealed baseline. Evaluation inputs use local Phase-7 caches only to locate normalized events and raw stores; raw replay and golden hashes are authoritative.

Artifacts: [evaluation directory](../experiments/phase8/routing_optimization_v1/README.md), [engine interfaces](routing_engine.md), [frozen equivalence contract](../experiments/phase8/routing_optimization_v1/indexed_design.md).

Validation: 284 regression tests passed; raw/schema integrity, historical routing replay, all historical tag/artifact/source hashes, source-history hashes, exact quality and downstream replay passed. See the artifact validation_results.json and validation_logs.
