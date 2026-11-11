# Phase-6 architecture decision

Principal next direction: **IMPROVE_DETERMINISTIC_CORRELATION**.

The frozen policy reproduces deterministically but does not consistently preserve
synthetic episode boundaries. Same-destination weak links merge unrelated process
episodes, and transitive weak-link paths accumulate unrelated background activity.
Missing stable process/clock/source joins also fragment deliberately generated
episodes. Context can surface adjacent records, but cannot repair core membership.
A later separately authorized phase should review these policy failures against
this preserved baseline before building an analyst dashboard or adding AI.

## Measured core quality

12 histories, 6350 events, 4692 cases.
Micro pairwise precision: 0.004513; recall:
0.971643. Over-merges: 36; fragmented episodes:
5. These totals include independent singleton background truth and must not
be interpreted as attack detection accuracy. Purity and episode completeness are
recorded per history in the JSON; averages over many singleton cases can mask
serious boundary errors.

| History | Events | Cases | Pair precision | Pair recall | Over-merges | Over-splits |
|---|---:|---:|---:|---:|---:|---:|
| HISTORY_A_SMALL | 75 | 57 | 0.11764705882352941 | 1.0 | 3 | 0 |
| HISTORY_B_MEDIUM | 600 | 449 | 0.0033435497353023124 | 1.0 | 3 | 0 |
| HISTORY_B_SMALL | 75 | 55 | 0.23076923076923078 | 1.0 | 3 | 0 |
| HISTORY_C_SMALL | 75 | 58 | 0.0425531914893617 | 1.0 | 3 | 0 |
| HISTORY_D_SMALL | 75 | 60 | 0.0 | 0.0 | 3 | 2 |
| HISTORY_E_SMALL | 75 | 57 | 0.0392156862745098 | 1.0 | 4 | 0 |
| HISTORY_F_SMALL | 75 | 60 | 0.0 | 0.0 | 3 | 1 |
| HISTORY_G_SMALL | 75 | 60 | 0.0 | 0.0 | 3 | 1 |
| HISTORY_H_LARGE_FIXTURE | 5000 | 3703 | 0.0022231733124093494 | 1.0 | 4 | 0 |
| HISTORY_H_SMALL | 75 | 16 | 0.3169491525423729 | 1.0 | 1 | 0 |
| HISTORY_I_SMALL | 75 | 59 | 0.14634146341463414 | 0.16666666666666666 | 3 | 1 |
| HISTORY_J_SMALL | 75 | 58 | 0.0625 | 1.0 | 3 | 0 |

## Context budget tradeoff

Counts below are summed case-context associations, not unique source events.
The denominator is all same-episode context in the history, including evidence
outside the discovery window. The per-reason cap remains 10 at every budget.
No production default is selected or changed from these engineering fixtures.

| Budget | Relevant selected / all relevant | Irrelevant selected | Required retained / required | Deferred |
|---|---:|---:|---:|---:|
| 5 | 36 / 53 | 23360 | 28 / 34 | 204558 |
| 10 | 36 / 53 | 46326 | 28 / 34 | 181592 |
| 20 | 36 / 53 | 46326 | 28 / 34 | 181592 |
| 40 | 36 / 53 | 46326 | 28 / 34 | 181592 |

| Rank-only ablation at budget 20 | Relevant selected | Irrelevant selected | Required retained |
|---|---:|---:|---:|
| FULL_CURRENT_RANKING | 36 | 46326 | 28 |
| WITHOUT_CONTRADICTION_COMPONENT | 36 | 46326 | 28 |
| WITHOUT_HYPOTHESIS_REQUIREMENT_COMPONENT | 36 | 46326 | 28 |
| WITHOUT_SHARED_ENTITY_COMPONENT | 36 | 46326 | 28 |
| WITHOUT_TEMPORAL_COMPONENT | 36 | 46326 | 28 |

An unchanged ablation score means no measured contribution in this fixture and
candidate population, not that the signal is generally dispensable. Temporal
score is often constant inside the nominal window; removing it cannot then change
ordering. The scoped-identity ablation does not remove shared-literal discovery. Budget 5
weakly dominates the larger budgets on these measured retention/noise counts;
this limited, discovery-saturated suite does not justify a universal default.

## Next evidence, display and provenance

Next-evidence classifications: `{"CANNOT_DETERMINE": 101, "REDUNDANT": 26, "USEFUL_AVAILABLE": 40, "USEFUL_NOT_AVAILABLE": 80}`.
Episode/category availability adjudicates suggestions without model judgment.
The ledger cannot certify calibration, identity proof or successful outcomes;
CANNOT_DETERMINE is retained for those proof questions. Background-only suggestions
are not adjudicated in this V1.

Collapsed analyst JSON totals 41.5731% of the detailed Phase-5 text bytes
on the episode cases measured. Median initial core/context reference-list size
is 0.052265% of that case's complete
source history bytes (a history-size-dependent denominator). Every final case also has exact source, raw,
normalized and initial reference-view byte measurements. All 6350
raw references were verified. Low initial display volume is a presentation result,
not a security claim. Token counts are unmeasured; bytes are exact.

Historical IDs/revisions/snapshots, previous/next, timestamp state, merge/split
lineage, diff, event/context history, hypothesis/claim history, claim-to-raw trace
and raw-to-case/claim/hypothesis lookup are implemented. Stable content-bound
cursors paginate case/event/context/graph/raw-reference results. Rich archives are
validated on episode prefixes; full histories undergo deterministic batch graph
and membership replay. Complete current graph/journal bundles are also published
for all histories and indexed in current_view_manifest.json. This does not benchmark a full rich 5,000-event archive.

## Performance and storage

Wall-clock seconds; correlated observations on this one lab process, not service
SLOs. P95 is descriptive; the report includes sample counts and measured workload
throughput. Routing uses its existing configurable max_events=10000 for this run.

| Stage | Observations | p50 s | p95 s | max s |
|---|---:|---:|---:|---:|
| case_grouping | 12 | 0.003285 | 0.368068 | 0.368068 |
| claim_trace | 141 | 0.041172 | 0.191827 | 0.268622 |
| context_index | 12 | 0.001513 | 0.170963 | 0.170963 |
| context_ranking | 4692 | 0.037183 | 0.044917 | 0.610686 |
| evidence_broker_lookup | 100 | 0.000188 | 0.000239 | 0.000350 |
| graph_build | 12 | 0.038071 | 2.858270 | 2.858270 |
| graph_update_full_rebuild | 34 | 0.001431 | 0.014301 | 0.015104 |
| ingest | 48 | 0.001154 | 0.066599 | 0.326033 |
| investigation | 25 | 0.101997 | 3.931904 | 207.602742 |
| normalize | 48 | 0.001080 | 0.073833 | 0.597896 |
| replay_grouping | 34 | 0.000127 | 0.000917 | 0.000987 |
| routing | 12 | 0.053277 | 46.662116 | 46.662116 |

Peak process RSS: 2230936 KiB. Graph updates rebuild the
snapshot. Routing still materializes pairwise relations, and generalized claim
validation repeatedly expands a whole-snapshot visibility view. Pagination bounds
display but still hashes complete results. The legacy combined graph exporter
also rehashes the complete journal per edge; its large export was interrupted.
The Phase-6 current-view publisher writes the identical canonical graph/journal
contracts and leaves that optional export on demand, preserving frozen graph IDs.
Those costs precede any claim of
enterprise or low-latency streaming scalability.

**Storage recommendation:** retain exact-byte files plus DuckDB for one serialized
student/lab writer. Do not migrate in Phase 6. PostgreSQL would clearly help atomic
multi-record publication, concurrent ingestion and indexed revision lookup if
those become requirements, but would not cure the observed grouping or repeated
whole-snapshot processing costs. Current exclusive writes and replaceable pointers
lack transaction-wide crash recovery and writer coordination. Multi-process writes
and full DuckDB indexing throughput were not benchmarked; adequacy is scoped to
the reproducible single-writer fixture workflow, not a concurrent SOC service.

## Answers to the Phase-6 questions

A. Cases are exactly reproducible across prefix replays; semantic boundaries have
measured over-merges and over-splits.

B. Identity safeguards protect distinct hosts/principals and unresolved PID/time
joins, but weak-link accumulation can still erase useful incident boundaries.

C. Bounded context recovers some same-episode neighbors. Discovery misses and noisy
inclusion remain; larger budgets do not change core boundaries.

D. All normalized events retain verified original raw provenance. Historical
claim/reverse navigation is exercised on archived episode snapshots.

E. Immutable navigation and replay work at the documented archived/replay scopes;
full-history rich archive scaling remains unmeasured.

F. Frozen weak-link grouping, routing pair enumeration, repeated full-snapshot
claim validation, result hashing and single-writer publication are the demonstrated
or source-identified bottlenecks. No semantic-model task is justified by them.

LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE

FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET

PROVIDER_CALLS = 0
