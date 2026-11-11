# Frozen semantic comparison contract (before implementation)

Phase-7 routing engine and correlation source remain byte unchanged. INDEXED_V1 is a separate implementation. Its signals and candidates retain the exact Phase-7 semantic derivation/version/hash and policy bindings. The new run envelope records implementation_version=INDEXED_V1; an external execution record binds its source hash. No timing or index metadata enters evidence.

The strict routing projection removes ONLY the top-level implementation_version. It retains every other field, including candidate IDs, signal IDs, all provenance, timestamps, missing/indeterminate states, rule evaluations, scores, reasons and policy hashes. JSON object keys are sorted, compact ASCII JSON is hashed. Existing deterministic array ordering is retained and compared exactly, a stronger constraint than unordered membership equality. Cases are sorted by case ID in both reference and replay. No other field is excluded.

Before optimization, golden gzip JSON snapshots preserve complete routing, graph, cases, hypotheses, and all-case contextual retrieval with the Phase-7 empty-hypothesis retrieval convention. Each decompressed semantic object and compressed file is SHA-256 bound. Full investigation downstream replay is separately scoped to the profiled largest case, including hypotheses and next evidence. Historical cached graphs are inputs for event discovery only: routing is rerun from raw-verified events and checked against cached candidates, and graphs/cases are rebuilt.

Storage note, fixed before optimization: contextual records contain repeated snapshot provenance. The golden contextual section stores each event membership plus SHA-256 of its entire canonical ContextEntry, in exact retrieval order. This compares every ContextEntry field without storing repeated full snapshots. No ContextEntry fields are dropped from hashing. The baseline seal is written only after all histories finish; interrupted unsealed writes are resumed after byte verification.

## Planned joins

All native routing joins require equal sensor and available timestamps inside the exact inclusive window. No cross-sensor ordering is resolved. The unchanged legacy pair predicate and native mapped-field checks remain authoritative for parent/process relations.

| Family | Required index keys | Compatible types | Remaining predicate / missing behavior |
|---|---|---|---|
| parent_process | sensor, exact host entity key, mapped ProcessGuid / ParentProcessGuid | creation → creation | original correlation fact equality, PRESENT mapped GUIDs, forward inclusive time; absent/malformed GUID cannot emit a native signal |
| process_network_connection | sensor, exact process entity key | creation → network | original entity intersection, both mapped ProcessGuid PRESENT, forward inclusive time |
| authentication_then_process | sensor, exact host AND user entity keys | authentication → creation | original host/user entity intersection, forward inclusive time |
| alert_matching_destination | sensor, PRESENT exact destination string | alert ↔ network | original mapped field equality, symmetric inclusive time |
| repeated_executable | sensor, event type, each exact host entity key, PRESENT Image | identical type | query uses the first host entity exactly as before; inclusive backward window, count threshold, complete member list |

Entity keys retain the historical scoped representation. No username, principal, destination, or time association gains strength. Same-host, same-user and temporal-nearby edges discarded by native routing need not be materialized; the public historical correlate API and the Phase-3 graph builder remain unchanged. No index is used as evidence.

Index postings are ordered by exact datetime and event ID. Bisect window bounds produce a conservative candidate range; the frozen timedelta.total_seconds predicate makes the final decision. Pair discovery is deduplicated by sorted event IDs with a separate set of discovery families. Every legitimate family still runs; final signals retain historical signal-ID deduplication and sorting.

Batch rebuild is authoritative. An index owns validated event copies and supports add, remove/rebuild and neighbor queries; updates invalidate sealed postings until rebuild. Provenance binds the complete source snapshot, schema version, code hash and window. No persisted result cache is introduced. A stale provenance assertion fails closed. No concurrency is needed.

The context hash uses a strict Merkle representation: `identity_basis` nodes are replaced by hashes of their complete canonical node objects (also preserved in the golden graph). All other entry fields are hashed directly. Order and multiplicity of identity nodes are preserved. This prevents cubic repeated serialization of shared nodes; it does not remove semantic fields. The final baseline seal binds this representation; earlier unsealed attempts are not references.

## Work counters

`candidate_pairs_generated` / `predicate_evaluations` count pair-level predicate passes, not every scalar Boolean subexpression. The legacy count sums both unordered pair scans; the indexed count is the deduplicated pair loop. `pair_discoveries` counts pre-dedup discoveries, `index_lookups` counts bisect range queries including repeated-executable membership, and `repeated_membership_visits` is reported separately. Final `relations_emitted` counts unique native signals, not the discarded correlate intermediates. Instrumented legacy family counts include those intermediate correlations.

Sorted integer-microsecond bounds are exact for normalized UTC observations, including equal timestamps and the inclusive boundary. Raw replay validation guarantees that the authoritative router consumes exactly those normalized observations. No absolute-time float bucketing or guessed cross-sensor calibration is introduced.
