# Execution contract

BOUNDED_WHOLE_HISTORY_ZEEK_V1 is a separate executor for native Zeek observations and the frozen endpoint-only Phase-11D rule contracts. It is one logical history with empty external rarity history. It does not implement a general mixed-sensor endpoint streaming router. Applicable Zeek contracts require a separately validated predicate execution profile and are rejected by this version.

SOURCE_RECORD_ID is an exact occurrence/content/location identity. Scoped ZEEK_CONNECTION references remain distinct nodes. Only explicit incident relation allowlists can enter case union. Native mapping versions and source field meanings are unchanged. Unmapped data are preserved, partial input remains explicit, and unsupported records remain auditable outside admitted cases.

Canonical state is source/policy/implementation bound. Global entity postings and anchor components freeze before decisions; chunks and source file order have no semantic role. Source order and event time are distinct. No timestamps are made monotonic, and the historical `20min` directory name does not establish duration.

All runtime and private derivative state stays under ignored `data/`. Reports contain aggregates, hashes and safe identifiers. No experimental inference/provider calls, telemetry collection, attack execution, containment, or external transmission.
