# Compact deterministic analyst case view — specification only

Authoritative content is typed evidence, stable references and deterministic derivations. Labels use fixed templates; prose is subordinate. The first implementation should be a bounded report, not a large UI. This audit does not implement it. Dependencies: case-context selection design in architecture_decision.md; `temporal_graph/models.py`, `cases.py:explain`, `interface.py:context`, `model_eval/packet.py` and `broker.py`.

| Section | Deterministic source and behavior |
|---|---|
| CASE SUMMARY | Case ID, revision, snapshot, selector version, source/selected/context counts, observation types. Say “no candidate supplied” for these fixtures; do not invent an alert trigger. |
| OBSERVED FACTS | Event type, scoped host/process identifiers, source timestamp, structured facts. Separate OBSERVED status from UNKNOWN influenceability. |
| HARD RELATIONSHIPS | Internal edge ID, endpoints, predicate, source support and derivation. Process entity on a network record is not process-creation telemetry. |
| SOFT / UNCERTAIN RELATIONSHIPS | Edge weights labelled engineering scores; assumptions, unresolved identities and pairwise comparison status. Context edges never imply membership or causation. |
| ACTIVE HYPOTHESES | Existing hypothesis IDs, status, type, typed supports, revisions. Zero hypotheses is displayed explicitly. |
| SUPPORTING EVIDENCE | Expand hypothesis support links to event/fact/edge references; mark category-only support as such. |
| WEAKENING / CONTRADICTORY EVIDENCE | Existing contradicted_by links; distinguish direct contradiction, weakening and missing evidence. The failed authentication remains visible. |
| MISSING EXPECTED EVIDENCE | Per-hypothesis category and reason, with source availability separate from case availability and broker availability. |
| UNRESOLVED QUESTIONS | Missing process attribution, authorization/context, identity and clock questions with exact triggers. No generic threat story. |
| WHY THIS CASE WAS CREATED | build_cases connected-component rule and selector result; routing candidates separately when actually present. |
| WHY EACH EVENT IS INCLUDED | Case.grouping_reasons root/joined_from/edge_ids/score and explicit override, if any. |
| RAW-EVIDENCE LINKS | Event ID → raw_record_id → hash, byte offset/length, parser and source identity; explicit authorized drill-down, no arbitrary path input. |

Initial cards show observations, uncertainty and hypotheses without repeated full provenance blocks. Expand an event for metadata, then structured fields, then selected raw fields and eventually a verified complete record when a bounded full-record route exists. Keep source literal, inference, reviewer annotation and source influenceability visibly distinct.

Other-case context must be separate from members: show source/fixture scope, why discoverable, why excluded, relation evidence if any, and access status. For missing_link, expose existing below-threshold external edges. For clock_ambiguity, a fixture/session inventory can expose both singletons; there is no graph-adjacency edge to traverse. Do not infer cross-host relevance in production merely from a shared GUID literal. Production context requires an explicit authorized investigation scope and bounded query/index contract.

Acceptance examples from the frozen reports: a reviewer can see the missing_link destination and missing ProcessGuid without merging; can see two clock identities with ORDER_UNRESOLVED; can find 4625 and its weakened hypothesis; can distinguish retrieval request from completion; can verify exact source bytes by stable reference. These are future acceptance criteria, not new cases or a completed UI test.
