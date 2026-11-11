# Phase-9 validation

`VALIDATION_SEMANTIC_MISMATCH_COUNT = 0`; `MATERIAL` optimization; `INTERACTIVE_LAB_FEASIBLE` on the documented synthetic lab thresholds.

The frozen corpus includes 187 claim graphs, 1040 claims, all 200 Phase-6 controls and 13 replayable Phase-4 model claims. The full regression/integrity suite is recorded with the evaluation.

5,000-event validation: 225.259 → 2.088 s (107.90×). The same Phase-8 full investigation timer falls from 232.160 to 15.002 s; inclusive pipeline time is 28.930 s. Graph construction/replay now dominates. Next: `OPTIMIZE_GRAPH_NEXT`. Context-ranking limitations remain unchanged.

Read the [complete report](../experiments/phase9/claim_validation_optimization_v1/README.md), [semantic comparison](../experiments/phase9/claim_validation_optimization_v1/semantic_equivalence_results.json), [performance results](../experiments/phase9/claim_validation_optimization_v1/performance_results.json), [design](../experiments/phase9/claim_validation_optimization_v1/indexed_validator_design.md) and [claim-validation API](claim_validation.md).

The historical investigation package and validator remain byte-identical. The current analyst CLI uses the separate INDEXED_V1 package. All raw checks remain active; no raw/provenance truth cache or new recursive-support policy is introduced. No production-readiness claim.

`LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE`

`FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET`

`PROVIDER_CALLS = 0`
