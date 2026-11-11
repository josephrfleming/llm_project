# Phase 9 — semantics-preserving claim validation optimization V1

Starting HEAD: `8d0e701233b0d26207fae6d1ca95f667e360e9b8`. Branch: `phase9/claim-validation-optimization`. One local implementation/evaluation commit; no push. The resulting commit is the commit containing this report; its parent is the starting HEAD (avoids a self-referential commit hash in tracked artifacts).

`VALIDATOR_IMPLEMENTATION = INDEXED_V1`
`VALIDATION_POLICY = existing semantics`
`VALIDATION_SEMANTIC_MISMATCH_COUNT = 0`
`CLAIM_VALIDATION_OPTIMIZATION_VALUE = MATERIAL`

## Frozen semantics and scope

The complete semantic projection was fixed before implementation in `semantic_projection.json`: canonical UTF-8 JSON, sorted object keys, unchanged array order, no semantic fields removed. Inputs preserve whole claim/evidence graphs, packets, hypotheses, snapshot/provenance bindings and complete legacy outputs. Reference gzip files and canonical hashes were written before optimization and are immutable. Direct stored Phase-5 replay uses the preexisting artifact/result bytes frozen in historical_freeze.json and the identical CLAIM-node results already captured before optimization; historical next-evidence UNKNOWN IDs/order remain intact. Baseline acquisition is recorded separately from repeated benchmarks.

The golden comparison covers **187 claim graphs and 1040 claims**, including every available archived Phase-6 claim graph/revision, every episode-intersecting case in all 22 Phase-7/8 cached histories, six regenerated Phase-5 cases plus direct replay of all six stored Phase-5 graphs, and all 60 Phase-4 JSONL fixtures (64 additional graphs). All **200 Phase-6 mutations/controls** reproduce exact historical verdicts. Seven replayable Phase-4 model responses contribute **13 claims**; five other available attempt records are explicitly excluded for unavailable/schema-invalid/binding-invalid replay inputs, retained in `phase4_golden_manifest.json`. These strata overlap; they are coverage counts, not independent samples. Background-only cases not previously materialized as claim graphs were not promoted into a new scientific evaluation corpus. Every available archived claim graph, including background-only archived cases, is included.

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
| 75 | 53 | 4.863 | 0.477 | 10.20x | 241.8 / 241.6 | 3 |
| 600 | 6 | 1.760 | 0.216 | 8.16x | 326.3 / 326.6 | 3 |
| 5,000 | 65 | 225.259 | 2.088 | 107.90x | 2112.4 / 2104.5 | 3 |
| 10,000 | 16 | 141.542 | 7.650 | 18.50x | 5623.4 / 5611.9 | 1 |

Identical serialized inputs, independent fresh processes per implementation, warm filesystem, no warmup. Wall time includes context construction and unchanged raw checks; CPU and claims/sec are recorded in JSON. Lightweight call-count instrumentation is included equally in both paths. RSS is the process high-water including input JSON/gzip deserialization and model construction; it is not incremental index memory. Three-sample medians and descriptive p95/max are reported where available. The 10,000-event larger scale uses one observation per implementation; no tail latency estimate is claimed. No 25,000-event fixture was attempted: the reused 10,000-event graph already substantially expands dense derived relations, and larger graph generation would broaden the phase beyond the dominant validator measurement.

At 5,000 events, full event/source-map/projection record visits fall from **975,000 to 25,000**, and full relation-map/filter/projection visits fall from **9,126,975 to 187,220**. These are exact structural loop counts, including indexed read-only projections but excluding additional canonical serialization traversal; the separate typed hard-edge candidate pass is also recorded. Raw verifications remain **2094 versus 2094**; none are skipped. Lookup/scan definitions and per-stage measured counters are in JSON. The 75-, 600- and 5,000-event cases are selected deterministically by maximum claim count within that scale's existing evaluation cases; scale and scenario differ, so cross-scale timings are not a pure asymptotic experiment. The 10,000-event fixture reuses the exact Phase-8 performance-only events/store, routes with INDEXED_V1 and selects its largest core, with a prospectively fixed performance-only volume of the first 16 claim IDs in lexical order (all other node types and retained-endpoint edges remain). Both validators receive the same full snapshot and this same claim graph; this workload does not measure full-case 10k investigation latency.

## Same full pipeline and quality

| Stage | Phase 8 seconds | Phase 9 seconds |
|---|---:|---:|
| ingest | 0.530 | 0.508 |
| normalize | 0.745 | 0.719 |
| route | 3.409 | 3.282 |
| graph | 8.126 | 7.687 |
| anchor_binding | 1.047 | 1.145 |
| group | 0.389 | 0.357 |
| hypotheses | 0.009 | 0.008 |
| context_envelope | 1.086 | 0.994 |
| broker | 0.027 | 0.022 |
| next_evidence | 0.033 | 0.031 |
| claim_evidence_graph | 0.008 | 0.006 |
| claim_validation | 220.280 | 3.421 |
| analyst_rendering | 0.230 | 0.222 |
| full_investigation | 232.160 | 15.002 |

The existing `investigate()` timer excludes initial ingest/normalize/routing/graph/anchor/group/hypotheses and rendering. Inclusive total pipeline latency is **246.644 → 28.930 seconds**. The unlabelled investigate residual, principally packet construction with full graph replay, is **10.727 → 10.529 seconds**. It is not counted as claim validation. Phase-9 downstream hashes equal every Phase-8 case, hypothesis, envelope, next-evidence, claim, validation and rendering hash exactly. All 22 frozen routing/correlation quality histories remain unchanged. Unrelated stage variance is not attributed to the optimizer.

The new dominant work is graph construction plus graph replay during packet construction, not validation. Remaining validator cost is principally one expanded-view canonicalization/index build and unchanged raw/provenance replay; see measured stage times. No next-bottleneck optimization was attempted.

## Stress, tests and engineering implication

12 bounded stress scenarios passed with zero mismatches, plus all 200 historical controls. The full Phase-1–9 regression suite passed (see `validation_results.json` for the recorded count and command). Tests cover read-only contexts, exact predicates, origins, IDs, snapshot binding, hard/soft and request/completion distinctions, identity/time safeguards, contradictions, unsupported recursive/cyclic support, root/leaf corruption, repeated raw verification, file mutation/deletion/recovery, stale registry/context invalidation, shared-evidence batches, ordering and CLI diagnostics. Historical artifact manifests, tags, source hashes and all golden hashes are reverified by `scripts/phase9_integrity.py`.

Prospective engineering thresholds are <=30 seconds inclusive pipeline time for INTERACTIVE_LAB_FEASIBLE, <=300 seconds for BATCH_LAB_FEASIBLE, otherwise TOO_SLOW_FOR_INTERACTIVE_USE. They are local lab thresholds, not industry SLAs. This run is **INTERACTIVE_LAB_FEASIBLE**, close to its threshold; one synthetic full-pipeline timing is not a production-readiness claim. Context-ranking quality limitations remain preserved.

Recommended next direction: **OPTIMIZE_GRAPH_NEXT**, based on the new construction/replay profile. Context ranking remains a separate known quality limitation; this recommendation does not authorize changing its policy.

`LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE`
`FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET`
`PROVIDER_CALLS = 0`

## Reproduction and custody

Baseline scripts: `phase9_baseline.py`, `phase9_fixture_baseline.py`, `phase9_phase4.py`. They capture the original validators before implementation; the main baseline refuses overwrite and checks the required starting commit. Golden blobs are canonical hash-bound immutable references, not caches. Cached build stores supply original raw evidence; paths and hashes are retained. Historical Phase-4 responses are replayed locally without a transport. No historical artifact is regenerated with new timings.

Evaluation: `.venv/bin/python scripts/phase9_evaluate.py`; stress: `phase9_stress.py`; paired timings: `phase9_benchmark.py`; full pipeline: `phase9_pipeline.py` (same Phase-8 harness with only validator-pipeline imports and output destination changed). `phase9_larger_fixture.py` prepares the Phase-8-derived 10k input. Final integrity: `phase9_integrity.py --seal`, then `phase9_integrity.py --post-commit` after the single local commit. No push, provider calls, telemetry command execution, malware execution, containment, firewall changes or deployment.
