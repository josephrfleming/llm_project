# Synthetic versus real assumptions

No real telemetry is available. NOT_EVALUATED is used instead of an unsupported
YES/PARTIAL/NO conclusion. Synthetic observations below summarize the preserved
[Phase-10 report](../../phase10/graph_optimization_v1/README.md); no synthetic
fixture has been reclassified as real telemetry.

| Assumption | Synthetic behavior | Real-lab behavior | Holds? | Consequence |
|---|---|---|---|---|
| Field completeness | Bounded fixtures traverse pipeline | Not observed | NOT_EVALUATED | Measure by sensor/event family |
| Identity availability | Frozen identity safeguards exercised | Not observed | NOT_EVALUATED | Audit fallback strengths |
| Clock semantics | Frozen clock safeguards exercised | Not observed | NOT_EVALUATED | Audit offsets and unresolved ordering |
| Event-type coverage | Fixture event mix supported within bounded adapters | Not observed | NOT_EVALUATED | Classify real format/type gaps |
| Relationship density | Graph equality across 119 snapshots | Not observed | NOT_EVALUATED | Measure real neighborhoods and bridges |
| Case size | Known synthetic overmerges and fragmentation remain | Not observed | NOT_EVALUATED | Audit real case distributions |
| Context volume | Known noisy context ranking remains | Not observed | NOT_EVALUATED | Measure context growth without tuning |
| Raw provenance | Historical packet replay checks raw custody | Not observed | NOT_EVALUATED | Require exact real raw traceback |
| Routing latency | 5,000-event routing about 3.450 seconds | Not observed | NOT_EVALUATED | Measure real mix and case density |
| Snapshot preparation | 5,000-event setup about 6.025 seconds | Not observed | NOT_EVALUATED | Profile before proposing optimization |

No synthetic assumption has been shown to fail or hold on real lab data.
