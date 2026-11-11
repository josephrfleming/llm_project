# Phase-6 heterogeneous history validation V1

Run entirely offline:

```sh
.venv/bin/python scripts/validate_phase6.py
.venv/bin/pytest -q
.venv/bin/python scripts/validate_phase6.py --verify
```

Artifacts: `experiments/phase6/heterogeneous_history_validation_v1/`.
Generated raw histories and immutable replay stores are materialized under
`build/phase6/`. Source-native record fields and ingestion paths are deterministic;
raw IDs include the absolute source path, so relocating the repository changes IDs.
Exact source bytes are independently reproducible using the seed and generator.
The separate event-level ledger is never passed to normalization, routing, grouping,
context ranking, hypotheses or the evidence broker. No fixture text is executed.

A–J each use 75 events; B additionally uses 600, H additionally uses 5,000. These
12 workloads contain four sensor formats and benign administration, updates, DNS,
authentication, file activity and service restarts. They are engineering fixtures.
Only the SMALL matrix compares all scenarios at equal scale. MEDIUM/LARGE differences
are confounded by scenario; they are not a scaling law or deployment benchmark.

Core policy stays at threshold 4 with unchanged identity/PID/principal/clock rules.
Routing's existing configurable input cap is set to 10,000 for this evaluation;
its shipped default remains 1,000. Pairwise association metrics compare unordered
event pairs. Purity is an unweighted mean across cases. Episode completeness is the
largest contained fragment divided by episode size. Background events have separate
truth episodes, so association of unrelated background activity counts as an error.
Over-merge counts impure predicted cases; over-split counts fragmented truth episodes.
These metrics say nothing about real-world attack detection accuracy.

## Context budgeting

Budgets 5, 10, 20 and 40 keep the Phase-5 per-reason category cap of 10 and the
120-second nominal discovery window. All cases contribute, including background.
Relevant means same generated episode outside the core. Reports distinguish all
relevant history events, discoverable relevant candidates, selected relevant and
irrelevant candidates, required facts and deferred candidates. This exposes discovery
failures separately from ranking losses. Task facts are event-level synthetic facts,
not an independent human analyst judgment.

Rank-only ablations remove temporal proximity, scoped identity, expected hypothesis
category or weakening score. They preserve discovery rules, other components,
category caps and core membership. A component with no score variation cannot change
ranking; no observed effect does not establish general uselessness. The full suite
retains budget tradeoffs rather than fitting one missing-link or clock case.
Serialized byte counts are exact. Token counts are explicitly unmeasured because
there is no designated tokenizer/model; byte counts are not presented as tokens.

## Replay, evidence and limitations

Complete histories replay at four deterministic prefix boundaries with exact graph
and core membership checks. Creation and first context appearance are interval-censored
between these boundaries. Full hypothesis/missing-evidence/next-evidence states are
recorded for episode-intersecting cases. Immutable rich navigation archives cover
complete episode prefixes; full 5,000-event rich archive export is not benchmarked.

Next-evidence classifications use episode/category availability, including later
records. They conservatively retain CANNOT_DETERMINE for proof categories that the
ledger cannot adjudicate. Category availability is potential support, not proof of
causality, outcome or identity. Background-only suggestions are outside adjudication.
Generalized claim validation and broker latency focus on episode-intersecting cases;
all raw references are independently verified. Unsupported clock/identity predicates
are rejected by the closed predicate vocabulary; this does not add richer reasoning.

Performance reports expose observation counts, p50/p95/max, measured-stage throughput
and process RSS. The ingest measurement writes exact raw files; it does not include
per-event DuckDB indexing. Graph updates are full rebuilds. Cursor hashing, claim
validation visibility expansion and routing scans remain potential costs. No
enterprise scale, concurrent-writer or distributed-streaming claim is made.

See the artifact README and architecture decision for measured findings and the
principal next direction. LOCAL_MODEL_DECISION remains STOP_LOCAL_MODEL_LINE and
FRONTIER_COMPARATOR remains NOT_JUSTIFIED_YET; provider calls remain zero.

Complete current graph/journal views can be republished with `.venv/bin/python scripts/publish_phase6_views.py`; run `.venv/bin/python scripts/summarize_phase6.py` afterward to refresh the report and integrity inventory. The measured evaluator retains generated source copies under `histories/` in the artifact directory. `current_view_manifest.json` identifies full-history local stores; historical rich archives retain the documented episode-prefix scope.
