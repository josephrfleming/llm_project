# Phase 10 — semantics-preserving graph optimization V1

Starting HEAD: `b38b29978be122380193b7ca02b0f21527ccb181`. Branch: `phase10/graph-optimization`. New HEAD is the single local commit containing this report, with the starting HEAD as parent; this avoids a self-referential hash. No push.

`GRAPH_SEMANTIC_MISMATCH_COUNT = 0`

`DOWNSTREAM_SEMANTIC_MISMATCH_COUNT = 0`

`GRAPH_OPTIMIZATION_VALUE = MATERIAL`

## Diagnosis

The 5,000-event pre-change cProfile attributed 9.551 inclusive seconds to the facade, 5.055 to the historical builder, 1.636 to model_dump calls and 3.674 to model_validate calls (overlapping inclusive diagnostic times). The facade expanded the whole historical graph and revalidated every nested relation, time and provenance object. Historical graph construction contains no NetworkX insertion. Source replay and normalization are real work and remain required. The original packet path reconstructed the complete graph and reapplied anchor binding, then rebuilt policy views for case verification and explanations; its baseline unprofiled time was 12.184 seconds. It did not perform a literal JSON serialize/deserialize round trip inside packet(); the expensive equivalent was graph construction plus Pydantic dictionary conversion and input hashing.

The implementation executes the unchanged historical function in an isolated constructor namespace. All five substituted model schemas match the historical schemas and use normal validation. This eliminates an intermediate whole graph and preserves all semantic/version/snapshot IDs. GraphContext.from_events creates the authoritative graph once, freezes mutable event containers, shares canonical node/edge/time/provenance objects, and builds deterministic adjacency, evidence, relation, entity and event indexes. Packet projection resolves stable case IDs through those stores. A stored GraphContext constructor still requires authoritative replay before reuse.

Every packet retains source metadata, raw SHA256/length/ID verification and normalization. No raw evidence truth is cached. Case integrity, membership reasons, bridge/counterfactual semantics, context ranking, requirements and claim predicates remain unchanged. Historical packet, investigation, correlation policy and original graph packages are byte-identical. The current investigation pipeline accepts explicit graph_context/context_index reuse; Archive.capture creates one context/index for all cases or accepts an already verified context. Historical artifact rendering remains bound to stored revisions.

## Golden scope and exact comparison

The primary pre-change manifest seals **119 distinct snapshots across 253 graph-bearing references**, retaining the complete canonical Graph and section hashes of downstream inputs/outputs. It includes all 22 Phase-7/8 histories, all available Phase-9 graph fixtures and archived revisions, six Phase-5 fixtures, Phase-4 fixture graphs, Phase-6 control inputs, and the existing 10,000-event performance graph. A supplemental scan verified every stored graph bundle using the unchanged Phase-9 oracle and found zero additional unique graphs. Immutable original Phase-9 artifacts remain the downstream reference store; no historical blob was overwritten.

The completed replay checks all **119 graphs and 207 stored packet/validation inputs**. Exact graph equality includes nodes, attributes, edge IDs/endpoints, hard/soft class, identity/time uncertainty, supporting evidence, provenance, strength, candidates, indexes, metrics and Snapshot. Complete packet bytes and stored validation outputs match. The original Phase-8 harness also recomputes routing, every case, hypotheses and context-entry hashes for all 22 histories. The full pipeline reproduces all seven case/hypothesis/envelope/next-evidence/claim/validation/rendering hashes. All 24 complete historical capture bodies also match the frozen Phase-9 implementation. Original Phase-6 archive bodies retain their older implementation-bound envelope/next-evidence IDs; those stored bytes are separately preserved, not overwritten with current regeneration.

A representation-order guard preserves a legacy subtlety: packet source_fields arrays iterate the insertion order of event.facts dictionaries. Canonical graph JSON sorts those dictionary keys. The evaluator uses either the original stored order or the authoritative raw normalizer order, and requires that it exactly matches the order preserved in the frozen packet. Context reuse also requires an insertion-order-sensitive representation hash, in addition to the canonical content hash. No packet array is sorted differently to hide a mismatch.

Held-out Phase-7 quality is reproduced exactly: precision **63.3886%**, recall **94.5774%**, F1 **75.9040%**, over-merges **2**, fragmented episodes **10**, exact recovery **18 / 30**. No policy was selected or tuned on held-out data.

## Paired performance

Each cell is legacy / optimized seconds; RSS is MiB. Independent fresh worker processes run sequentially, one warmup and three measured repetitions at 75/600/5,000 events; one measured repetition after warmup at 10,000. These are descriptive medians, not tail-latency guarantees. Both paths use identical inputs and compare every measured packet, case view and context hash. Context initialization/canonical-byte creation is charged once to optimized total, including the representation hash. Serialization subsequently uses cached immutable bytes. Packet times retain raw replay.

| Events | Graph | Packet replay | Case projection | Serialization | Total graph related | Speedup | Peak RSS |
|---|---:|---:|---:|---:|---:|---:|---:|
| 75 | 0.071 / 0.044 | 0.126 / 0.040 | 0.008 / 0.005 | 0.040 / 0.001 | 0.259 / 0.192 | 1.35× | 188.3 / 178.0 |
| 600 | 0.631 / 0.319 | 0.840 / 0.133 | 0.018 / 0.011 | 0.209 / 0.001 | 1.718 / 1.031 | 1.67× | 420.9 / 319.0 |
| 5,000 | 7.130 / 3.649 | 10.116 / 1.917 | 1.324 / 0.164 | 3.081 / 0.001 | 22.921 / 12.163 | 1.88× | 2389.2 / 1701.9 |
| 10,000 | 17.177 / 7.589 | 27.469 / 4.318 | 0.637 / 0.485 | 7.807 / 0.001 | 56.573 / 29.590 | 1.91× | 5249.8 / 3872.8 |

Total graph-related time sums initial graph construction, anchor binding, snapshot context setup, one packet, case projection and graph serialization/hash. Context ranking is measured separately in JSON and is not optimized or included in this total. The 10k measurement materializes full packets and context views; it is not a full 10k claim investigation latency measurement. Scale fixtures differ in topology, so these are workload results, not a pure asymptotic experiment. The 25k scale was not attempted: expanded graph serialization and the existing 10k memory high water already warrant bounded lab replay before a larger fixture.

RSS is the whole process high water including input parsing, warmup and garbage collection behavior. The memory report additionally records node/edge populations, serialized/cached bytes, eliminated duplicate model populations and a separate 75-event tracemalloc/provenance-object diagnostic. Canonical serialized content stays expanded; structural sharing reduces in-memory object duplication. No memory claim is based only on shallow object sizes.

## Full pipeline

| Stage | Phase 9 seconds | Phase 10 seconds |
|---|---:|---:|
| ingest | 0.508 | 0.544 |
| normalize | 0.719 | 0.754 |
| route | 3.282 | 3.450 |
| graph | 7.687 | 4.063 |
| anchor_binding | 1.145 | 0.091 |
| group | 0.357 | 0.362 |
| hypotheses | 0.008 | 0.007 |
| snapshot_context_setup | 0.000 | 6.025 |
| context_envelope | 0.994 | 1.779 |
| broker | 0.022 | 0.031 |
| next_evidence | 0.031 | 0.038 |
| claim_evidence_graph | 0.006 | 0.007 |
| claim_validation | 3.421 | 2.757 |
| analyst_rendering | 0.222 | 0.224 |
| full_investigation | 15.002 | 5.885 |

Inclusive latency is **28.930 → 21.405 seconds**. Full investigation excludes initial ingest/route/graph/anchor/grouping/context setup and rendering; its residual includes packet integrity/materialization and policy explanation work. Initial canonicalization and index setup are included separately, not omitted. Phase-9 numbers are its preserved prior measurement; this is a full-pipeline reprofile, not a multi-run paired pipeline experiment. The paired graph measurements above provide the controlled timing comparison.

The new largest measured named stage is **snapshot_context_setup** at **6.025 seconds**. It is left for a separate phase. Existing case policy/explanation functions still rebuild some NetworkX views; the profile identifies this application work without claiming all graph work disappeared.

## Decision and limitations

`NETWORKX_REMAINS_ADEQUATE_FOR_LAB`. The dominant eliminated cost was application-level graph conversion/reconstruction, not intrinsic NetworkX insertion. No backend migration or distributed graph infrastructure is justified by these measurements. No context ranking, identity, clock, graph quality, anchor gating or claim/evidence policy changed.

`REAL_LAB_REPLAY_READINESS = READY_WITH_LIMITATIONS`. This is sufficient for bounded offline telemetry replay in a researcher-controlled lab, with measured latency/memory limits, full provenance and deterministic revision checks. It is not production readiness: synthetic precision remains about 63%, context ranking remains noisy, exact episode recovery is 18/30, and real source schemas, clock gaps and evidence completeness still need empirical evaluation.

Recommended next direction: `BEGIN_REAL_LAB_TELEMETRY_REPLAY`. Context ranking remains a separate known quality limitation. GraphDraft prepares add_event/add_relation/freeze_snapshot APIs but batch rebuild is still authoritative; asserted relations cannot bypass batch semantics. No streaming daemon was added.

`LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE`

`FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET`

`PROVIDER_CALLS = 0`

## Validation and reproduction

Run scripts/phase10_baseline.py only at the required starting commit before implementation; it refuses to overwrite its seal. Later reproduction uses the sealed canonical blobs. Run scripts/phase10_run.py for complete graph/downstream equivalence, original quality harness, paired benchmarks and full pipeline; scripts/phase10_stress.py for eight bounded inert graph patterns; scripts/phase10_line_profile.py and scripts/phase10_profile.py for diagnostic attribution and allocations. Replay, quality, benchmark, profile and stress workers block socket connect/connect_ex. No provider transport, telemetry commands, malware, firewall actions, containment or deployment are used.

The regression record reports 336 passing tests (zero failures), covering all Phase-1–9 tests and new construction, schema equality, immutable canonical reuse, packet projection, context projection, stale version/content/order invalidation, raw alteration/deletion/recovery, historical isolation, deterministic ordering, archive reuse and incremental/batch tests. Eight stress patterns cover one-host populations, shared destination, parent/children, contextual nonmembers, repeated claims, large-core/small-context, small-core/large-global and multiple revisions. Final integrity checks verify every frozen historical file and graph reference, source histories, all tags, quality and downstream hashes. One local commit only, no push, followed by a clean-tree check.
