# Routing implementations and exact replay

Phase 8 adds `evidence_first_soc.routing.indexed_engine.route`. Its implementation is `INDEXED_V1`; the existing `routing.engine.route` remains the unchanged Phase-7 router and the historical `soc route` / `soc replay-routing` path. The new implementation preserves the Phase-7 policy, candidate/signal identities, semantic derivation hashes, missing-field decisions, rule provenance and raw replay validation. `ANCHOR_GATED_SOFT_PROMOTION` remains the selected downstream correlation policy, with threshold 4 and the existing core/context distinction.

Use normalized event JSON/JSONL and the store containing its raw records:

```sh
soc --data-dir STORE routing profile normalized.json
soc --data-dir STORE routing profile normalized.json --implementation LEGACY_PHASE7_ROUTER
soc --data-dir STORE routing compare normalized.json --legacy --optimized
soc --data-dir STORE routing indexes stats normalized.json
soc --data-dir STORE routing explain-pair normalized.json EVENT_ID_1 EVENT_ID_2
soc --data-dir STORE routing run normalized.json --output indexed-run.json
soc --data-dir STORE routing replay indexed-run.json
```

The new run command publishes an immutable execution envelope at the chosen output path. It records the implementation/code hash separately from evidence. Indexed replay checks that hash and raw evidence before reconstructing the result. Historical routing bundles keep their historical implementation and timing. Separate indexed envelopes avoid collisions with historical bundles whose semantic run IDs are intentionally identical. Diagnostics expose mapped PRESENT/MISSING/MALFORMED states, original rule evaluations, pair discovery families, exact predicate inputs, historical pair relations and native signals. A missing index posting is never substituted for a rule evaluation.

`TemporalIndex(events, window_seconds)` owns event copies and supports `add_event`, `remove_event`, `rebuild`, `query_candidate_neighbors`, `logical_entries`, `provenance` and `validate_provenance`. Mutations mark postings dirty; queries rebuild before use. Provenance binds the full normalized snapshot, schema, build source hash and temporal window. Indexes are derived/non-authoritative. There is no persistent result cache, background daemon or parallel execution.

Native joins use exact sensor/host/process/user keys and validated destination or executable values. Time postings use integer microseconds with inclusive bounds, then the historical predicates make the final decision. Parent, process-network, authentication-process and destination discoveries are deduplicated by pair while retaining all families. Repeated executable membership uses the original first-host rule and backward window. Correlation families discarded by legacy native routing are not materialized; the historical public correlate function and Phase-3 graph builder remain byte unchanged.

The routing semantic projection removes only `implementation_version` at the run top level. Every other routing field is compared exactly. Graphs, cases, hypotheses and contextual entries are independently hash checked. See the [frozen design contract](../experiments/phase8/routing_optimization_v1/indexed_design.md), [complexity analysis](../experiments/phase8/routing_optimization_v1/complexity_analysis.md), and [Phase-8 validation](phase8_validation.md).

The native routing identity and clock rules predate the stricter Phase-3 graph policy. Phase 8 retains those existing distinctions: native equal-sensor checks are unchanged, and no index grants cross-clock ordering or stronger identity. A shared username key can discover candidates only under the historical representation; it does not assert same principal.
