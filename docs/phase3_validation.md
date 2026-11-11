# Phase-3 validation

Change class: EVIDENCE-FIRST SOC PHASE 3. Validated locally on 2026-09-07 using Python 3.14.7. No network services, model calls, attacker command execution, firewall changes, or production changes were used.

## Baseline and recoverability

Required branch: `phase3/temporal-evidence-graph`.
Starting commit: `4ea6b2431e037ca4e83d10bd99483f9716256e21`.

| Historical tag | Unchanged annotated tag object | Recoverable commit |
|---|---|---|
| evidence-first-soc-phase1-v1 | 9ec486d10583bf5f0eee61172d7f76f65bc62e98 | 5b2caa558f95d09a1a3f85b4ee7a7ed4eff77873 |
| evidence-first-soc-phase2-v1 | 94a95029c0a59b926fb11e0cac8d7ab8ad8912b1 | 4ea6b2431e037ca4e83d10bd99483f9716256e21 |

`git fsck --full` passed. All 18 baseline fixture/schema files were compared byte-for-byte with the starting commit and were unchanged. The repository's ignored raw store contained zero files; all validation ingestion used temporary stores. Historical normalization, correlation, routing, rules, and storage implementation files are unchanged. The implementation commit is the Phase-3 commit immediately following the starting commit; inspect `git log -1` on this branch for its ID. Nothing was pushed.

## Tests and integrity

`pytest -q`: **119 passed**, including all **88 Phase-1/2 regressions** and **31 Phase-3 tests**. Existing pySigma/pyparsing deprecation warnings remain; there are no test failures.

Coverage includes stable IDs/canonical serialization, raw replay/tampering, scoped host/process/user identity, PID reuse and boot/start lifetime scope, clock skew/calibration/missing time, hard/soft validation, sparse and dense index construction, case creation/merge/split/recompute, changed-snapshot recomputation, historical journal replay/tampering, counterfactual bridges, support/contradiction/rejection, missing completion evidence, competing explanations, hypothesis/observation separation, stale case-revision hypotheses, file deletion versus creation, address time scope, Phase-2 candidate provenance, and graph/case/hypothesis CLI paths.

`python scripts/check_integrity.py`: 12 raw records reconstructed and verified; normalized and historical case replay passed; all discovered JSON schemas validated. Its historical console message still says “7 schemas”; the script actually validates every schema in the directory, including the six new Phase-3 contracts.

`python scripts/check_routing_integrity.py`: 8 raw records unchanged, 8 candidates, 4 rules, 5 historical candidate cases, provenance completeness 1.0, exact persisted routing replay agreement 1.0.

`python scripts/validate_temporal_graph.py`: graph and case replay matched at all fixture sizes, including reversed inputs. Raw bytes were unchanged at every size. The 30-event persisted bundle passed raw, Phase-2 candidate/rule, graph, case journal, historical case reconstruction, hypothesis category/sufficiency, and provenance checks. These agreement ratios describe observed validation results, not confidence in security claims.

## Fixture-scale measurements

A single local run replicated the three-event authentication/process/network sequence across independent hosts. Routing, graph build (including raw verification), and candidate-to-case grouping were timed separately. Values vary by hardware, filesystem cache, and runtime; they are engineering measurements, not scalability proof. Complete counters and the graph implementation hash are in [phase3_metrics.json](phase3_metrics.json).

| Events/candidates | Phase-2 route (s) | Graph build (s) | Case grouping (s) | Nodes | Edges | Cases | Relationship lookups | Index hits | Max degree |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 30 | 0.026298 | 0.015184 | 0.001530 | 141 | 320 | 10 | 20 | 100 | 30 |
| 300 | 0.817302 | 0.149982 | 0.011657 | 1,401 | 3,200 | 100 | 200 | 1,000 | 300 |
| 900 | 7.660846 | 0.466094 | 0.043231 | 4,201 | 9,600 | 300 | 600 | 3,000 | 900 |

At 900 events, the graph evaluated 600 candidate pairs rather than all 404,550 population pairs. Index-hit counts count posting memberships consumed by identity joins; they are instrumentation, not a database cache hit rate. Maximum degree is dominated by the sensor node shared across the fixture. The 80-event dense-identity regression emits 79 SAME_PROCESS adjacency edges; the 100-host sparse regression performs zero candidate-pair comparisons.

## Limits and next phase

Sparse adjacency intentionally omits some non-adjacent soft relationships. Parent-index fanout and dense candidate/history supports can still produce large outputs. Bridge partition enumeration and long journal replay have additional costs. Phase-2 routing retains quadratic paths and its default 1,000-event limit. There is no claim of production throughput or attack-detection efficacy.

Identity/calibration contracts are fixture-backed and conservative; cross-sensor reconciliation, endpoint ownership, file content verification, collection completeness, and automatic clock-jump detection remain unresolved. Hypotheses are simple deterministic explanations, not incident verdicts. No current binding verifies retrieval completion.

Storage is a local single-writer JSON journal, with one current snapshot pointer, absolute routing-manifest paths, and no historical-navigation UI. Cross-snapshot recomputation is available in the API; persisted CLI verification currently operates within a snapshot bundle. Historical artifacts remain readable and source-pinned.

Recommended Phase 4: evaluate a local/small model with the prepared read-only CaseContext and proposal-only output contract, adversarial telemetry fixtures, explicit evidence-ID checks, and no ability to change hard evidence. Phase 4 has not been implemented or invoked.
