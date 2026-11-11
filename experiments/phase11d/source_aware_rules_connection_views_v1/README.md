# Phase 11D — Source-aware rules and connection views V1

**PASS for bounded engineering validation.** Starting HEAD: `b5dbffb42ae12fc55db3298c352dd19c020718c1`. Branch: `phase11d/source-aware-rules-connection-views`. One local implementation/results commit; its identity comes from Git. No push or new tag.

Four hash-pinned successor fixture contracts evaluate applicability before missing fields and predicates. Scope is an explicit Windows endpoint mapping restriction for these process-executable fixtures, not a claim that the historical category-only YAML contained that restriction. All original rule files and historical semantics remain unchanged.

Across the same **49,192** historical event/rule pairs:

| Applicability | Count |
|---|---:|
| APPLICABLE | 0 |
| NOT_APPLICABLE_LOGSOURCE | 654 |
| NOT_APPLICABLE_EVENT_TYPE | 48,538 |
| NOT_APPLICABLE_SENSOR | 0 |
| APPLICABLE_BUT_MISSING_REQUIRED_FIELD | 0 |
| UNSUPPORTED_RULE_SEMANTICS | 0 |
| MALFORMED_RULE | 0 |

No predicates execute for these inapplicable pairs, so predicate MATCH and NO_MATCH are both zero. Applicable matches, nonmatches, missing fields, malformed event values, unsupported/malformed rules and sensor restrictions are covered synthetically. Unknown or changed rule hashes require a reviewed successor contract.

The historical 1,259 missing-Image results remain preserved. Under the new contracts **654 are logsource-inapplicable and 605 event-type-inapplicable; zero remain truly applicable missing-field results**. This follows the declared successor scope plus native type distinctions. It is not a retrospective correction of the old YAML's applicability.

The applicability-only routing comparison keeps the historical IR quality inputs and all scoring policy fixed:

| State | Historical | Successor comparison |
|---|---:|---:|
| IGNORE | 11,039 | 12,298 |
| INSUFFICIENT_EVIDENCE | 1,259 | 0 |
| RETAIN | 0 | 0 |
| INVESTIGATE | 0 | 0 |

Non-applicable pairs are omitted from scoring input and retained as typed applicability results. They are not rewritten to predicate NO_MATCH. Thresholds, INDEXED_V1 assembly, rarity and disagreement logic remain unchanged. This is 50 bounded historical batches, not whole-history routing. IGNORE does not mean benign or fully supported, and this comparison is not a new native production router or detection improvement.

All **654 scoped connection references** produce CONNECTION_VIEWs; **551 are cross-family and multi-record**. All **18/18 historical cross-batch groups** retrieve completely. The 12,298 UID-bearing source records appear exactly once across views; the 12 records without UID remain in the unchanged source layer. All four preserved source-index configurations are opened read-only, canonically reverified and used to rebuild all 654 views. Canonical view outputs match across chunk sizes 250, 1, 97 and 1,024 and their differing file orders.

Both endpoint roles remain lossless for 12,298 records, including **6,331 IPv6 occurrences per role**. Conn summaries expose available source protocol/service, duration and directional counters. Source-specific timestamps, raw locators and partial markers remain intact. The directory's 20min suffix still does not establish collection duration.

SOURCE_LINK_DOES_NOT_IMPLY_CASE_MEMBERSHIP passes: 1,000 real bounded audit cases retain identical membership, and synthetic tests cover repeated DNS, DNS+TLS, HTTP+files, cross-chunk linkage, separate capture scopes and rejection of forged hard source edges. The relation-consumer audit classifies 31 matching modules plus navigation paths. New source consumers have explicit runtime allowlists; historical schemas remain disjoint and receive no source-augmented graph.

Next evidence is mechanical inventory lookup: **1,370 AVAILABLE_VIA_SOURCE_LINK**, 2,554 UNRESOLVED, 654 SOURCE_COLLECTED_BUT_UNSUPPORTED and 1,308 SOURCE_NOT_COLLECTED across 5,886 declared requirement queries. A separate 108-query check on cross-batch groups finds **23 queries with targets outside the seed's historical batch**, totaling 10,534 returned record occurrences. No subjective reasoning or historical hypothesis/availability state changed.

The bounded equivalent-output context comparison returns **22 source-linked records** across four deterministic seeds. Historical selection materializes **996 candidate occurrences**; source-index retrieval enumerates **zero record pairs**, using four postings queries plus scope guards. Measured query time is **4.231018 s versus 0.002797 s**. Maximum query Python allocation peaks are **130,897,771 versus 11,672 bytes**. These measurements include tracemalloc overhead and exclude graph/index preparation. They do not measure all SQLite internal work, solve general ranking, or compare global incident retrieval.

All **12,298 association claims** pass predicate/type/record/reference binding; **61,490 invalid predicate/binding checks** are rejected. Shared UID does not establish DNS-query/TLS-SNI equality, malicious causality, authorization, transfer completion or endpoint file creation.

Sample selection was frozen before rendered views: minimum canonical scoped reference per requested category. Six categories are available, representing four distinct views; DNS+TLS and DNS+QUIC groups are absent and remain unavailable. Connection Levels **0–5 pass**, including paginated linkage reconstruction and **12 byte-verified raw drill-down occurrences**. Existing case navigation remains unchanged. Safe selection IDs are public; real rendered/normalized/raw content stays ignored locally.

Measured stages:

| Stage | Seconds |
|---|---:|
| Applicability contract build | 0.007984 |
| Applicability evaluation | 0.339536 |
| All connection-reference ID lookups | 0.049454 |
| Primary view construction | 3.378870 |
| Primary view JSON serialization | 0.095794 |
| Next-evidence inventory build | 0.167320 |
| Source-linked availability queries | 2.305771 |
| Sample progressive disclosure | 0.058147 |

Measurements reused warm local indexes and overlapped the offline regression suite; they are not an isolated or cold-start benchmark.

Main audit elapsed **53.293 seconds**; single-process peak RSS **390,332 KiB**. The three additional view configurations, bounded routing comparisons and claim tests are included in that workload. Source indexes were reused read-only, so no new source-index build time is claimed. Whole-history incident execution, overall context-ranking performance, combined system memory, detection efficacy and analyst usefulness are unmeasured.

**411 tests pass**: all 384 pre-existing tests plus 27 Phase 11D tests. The complete final suite includes the historical custody/regression modes; 303 existing dependency deprecation warnings were reported. Phase 11B and Phase 11C result bytes, historical source semantics, raw hashes, tag targets and baseline tracked files are verified unchanged. Phase 11C retains 12,310 records, 11,623 accepted / 683 partial / 4 unsupported, 551 resolved cross-family groups, zero conflicts, all 18 cross-batch groups, 12,352 validated relationships, all four partition results and raw traceability.

Reproduce locally using fresh ignored output storage:

```sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python scripts/phase11d_validate.py --work data/lab_replay_work/phase11d_rerun
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python scripts/phase11d_audit_consumers.py
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python scripts/phase11d_report.py
```

The final measured audit used `data/lab_replay_work/phase11d_v2`; an initial validation run is retained privately. The validator refuses work-directory reuse and checks baseline ancestry and byte preservation. It reads existing Phase 11B stores and Phase 11C source indexes; no telemetry is recollected. Run the full test suite and `phase11d_seal.py` after regenerating reviewed reports.

Library navigation is explicit: open FrozenSourceIndex, construct ConnectionViews, then use build/render, source_linked_ids, next_evidence, claims/validate_claim, or disclosure(reference, level, record_id=..., raw_root=...). Keep real outputs under ignored data storage; no model/provider transport is involved.

WHOLE_HISTORY_INCIDENT_REPLAY = NOT_EVALUATED_CAPACITY_LIMIT. The 10,000-event guard remains unchanged. The capacity document is design only.

REAL_LAB_DATA = UNLABELED_BACKGROUND. LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE. FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET. EXPERIMENTAL_PROVIDER_CALLS = 0. ATTACK_EXECUTION = 0. CONTAINMENT_ACTIONS = 0. NEW_TELEMETRY_COLLECTION = 0. Codex assisted the engineering; this is not zero total model activity. No private telemetry was transmitted externally.

Exactly one next direction: **BOUNDED_WHOLE_HISTORY_EXECUTION_DESIGN_AND_VALIDATION**, using disk-backed state, bounded routing/candidate work, incremental case revisions, snapshot integrity and explicit memory caps under separately justified execution gates. Stop after this phase's implementation and bounded validation.
