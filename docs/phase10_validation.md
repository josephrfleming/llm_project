# Phase-10 validation

Graph mismatches: 0 across 119 snapshots. Downstream mismatches: 0 across 207 stored packet/validation inputs, all 22 quality histories and all seven full-pipeline hashes. Held-out precision 63.3886%, recall 94.5774%, F1 75.9040%, over-merges 2, fragmented episodes 10, exact recovery 18/30.

5,000-event total graph-related work: 22.921 to 12.163 s (1.88×). Inclusive pipeline: 28.930 to 21.405 s. MATERIAL; NetworkX remains adequate for this lab. READY_WITH_LIMITATIONS.

See the [complete report](../experiments/phase10/graph_optimization_v1/README.md), [design](../experiments/phase10/graph_optimization_v1/graph_context_design.md), [performance](../experiments/phase10/graph_optimization_v1/performance_results.json), [memory](../experiments/phase10/graph_optimization_v1/memory_results.json) and [integrity manifest](../experiments/phase10/graph_optimization_v1/integrity_manifest.json). All prior artifacts/tags/source histories are preserved; one local commit, no push.

LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE

FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET

PROVIDER_CALLS = 0
