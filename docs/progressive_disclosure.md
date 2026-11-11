# Progressive evidence disclosure

The deterministic hierarchy is:

| Level | View | Stable downward references |
|---|---|---|
| 0 | Analyst case summary | Case, snapshot, hypothesis and next-evidence IDs; level 1 |
| 1 | Core events and grouping relationships | Event/edge IDs; context-envelope ID and level 2 |
| 2 | Contextual envelope display | Selected and deferred event IDs; level 3 |
| 3 | Selected structured event details | Event ID; full normalized level 4 |
| 4 | Full normalized event, including original fields | Verified raw-record reference; level 5 |
| 5 | Original raw record | Raw-record ID, full provenance, untrusted-data status |

`EvidenceBroker` in `investigation/broker.py` extends read-only evidence access independently of the frozen Phase-4 broker. Its old request API and bytes remain unchanged. New retrieval accepts `event_id`, `raw_record_id`, `entity_id`, `edge_id`, or a complete provenance object. It retrieves core, contextual, deferred and otherwise unselected snapshot events. Entity and edge results include their supporting events. IDs are looked up in snapshot maps; user strings are never used as filesystem paths.

Each retrieval verifies stored provenance, raw byte hash/length/identity and normalized replay. Full raw disclosure requires `raw_permitted=True` or CLI `--allow-raw`. Source strings are JSON-escaped in terminal output, including original records. Normalized original fields remain untrusted source content too. Caller authorization can deny the entire broker. There is no collector, network tool, model tool or action capability.

Responses use `AVAILABLE`, `AVAILABLE_CONTEXT_ONLY`, `AVAILABLE_RAW_ONLY`, `NOT_FOUND`, `NOT_IN_SNAPSHOT`, `NOT_PERMITTED`, `IDENTITY_AMBIGUOUS`, and `SOURCE_UNAVAILABLE`. An unresolved entity includes inspectable evidence but retains `IDENTITY_AMBIGUOUS`. Raw-only means verified raw bytes remain accessible when normalized replay disagrees; corrupt raw bytes yield `SOURCE_UNAVAILABLE`. A graph snapshot cannot be extended with new raw-only records; those require a separate future raw snapshot contract. Unknown IDs are `NOT_FOUND`; a mismatched requested snapshot or provenance outside the bound snapshot is `NOT_IN_SNAPSHOT`. Neither state implies benign activity.

No broker operation changes membership. `AVAILABLE_CONTEXT_ONLY` applies to every nonmember, including a record absent from the displayed envelope. Full raw retrieval is bounded to one addressed event or a snapshot entity/edge's support, not arbitrary file reads. V1 does not impose a byte pagination limit on an explicitly requested full record; large raw-record/entity result pagination remains follow-up work.

The six evaluation fixtures now have 12/12 broker raw trace-backs, versus the historical packet maps' 10/12 source references. The old packet maps themselves remain unchanged.
