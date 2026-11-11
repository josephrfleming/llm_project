# Historical navigation V1

`history.capture` archives a complete supplied graph/case view and its deterministic
investigation artifacts. It never recomputes membership by matching case names.
A single predecessor and single successor share a case ID with increasing revision.
Many-to-one and one-to-many event overlap creates explicit merge/split lineage and
new IDs. An overlap is a navigation relation, not a causal or identity assertion.

Graph and history bundles are content-addressed, exclusively created, read-only
files. A hash chain orders capture records. Old revisions retain their own graph,
hypotheses, context/deferred membership, claims, raw references and policy versions.
An explicit snapshot may have several capture revisions. Capture is single-writer;
concurrent writers can fork the chain and are rejected on reading. No distributed
or transactional writer coordination is claimed.

After normalizing saved logs and building a graph using the existing CLI:

```sh
soc --data-dir lab-data history capture --event-index 75 --timestamp 2026-09-08T12:00:00+00:00
soc --data-dir lab-data case list --limit 20
soc --data-dir lab-data case history CASE_ID --limit 5
soc --data-dir lab-data case show CASE_ID --revision 1
soc --data-dir lab-data case show CASE_ID --previous
soc --data-dir lab-data case show CASE_ID --revision 1 --next
soc --data-dir lab-data case show CASE_ID --snapshot-id SNAPSHOT_ID
soc --data-dir lab-data case show CASE_ID --at 2026-09-08T12:00:00+00:00
soc --data-dir lab-data case diff CASE_ID --from 1 --to 2
soc --data-dir lab-data case investigate CASE_ID --limit 5
soc --data-dir lab-data event history EVENT_ID
soc --data-dir lab-data claim trace CLAIM_ID
soc --data-dir lab-data raw verify RAW_ID
soc --data-dir lab-data raw references RAW_ID
```

A timestamp is an archive capture timestamp, not a claim of source-clock ordering.
It requires an explicit timezone. A retired case has no current view; select its
revision or a capture before retirement. Case history retains those retired rows.
Diff exposes core additions/removals, selected/deferred context changes, before/after
hypotheses, claims, grouping explanations, snapshots and policy versions.

Claim tracing resolves supporting events to normalized records, provenance and
verified raw IDs; raw references reverse this path through historical cases,
claims and hypothesis support/contradiction links. Raw bytes remain behind the
existing explicit broker raw-disclosure capability. Trace and reverse lookups
verify archived graph replay and original raw bytes; this is deliberately more
expensive than looking up a cached pointer.

## Pagination

`case list`, `case history`, `case events`, `case context`, `case claims`,
`case raw-references`, `event history`, `claim trace` and `raw references` return
`items`, `total`, `next_cursor` and a content binding. Pass `--limit` (1–1000) and
`--cursor` with the returned cursor. Context includes selected and deferred entries;
check the selected/deferred lists in `case show` for display status. Claim graph
pages enumerate nodes then edges; endpoints may be on another page.

Cursors bind the ordered result and query scope by SHA-256. A changed snapshot or
result rejects a stale cursor rather than continuing across changed data. This is
a stable offset over immutable results, not a database keyset index. Cursor creation
still hashes the complete result, so bounded output does not imply bounded lookup
memory or latency. The API accepts already deterministically ordered sequences.

The archived investigate view collapses evidence support and shows counts, bounded
core/context reference pages, hypothesis states, missing evidence and next evidence.
Use explicit detail commands to inspect complete records. Legacy Phase-5 commands
and unarchived views remain compatible.

## Phase 10 graph contexts

A GraphContext belongs to exactly one immutable snapshot and implementation/policy binding. Historical navigation must construct it from the requested historical graph, or retain that revision's context explicitly; there is no current-snapshot cache fallback. Cross-snapshot or changed-content reuse raises an error. Untrusted stored graphs receive authoritative batch replay before reuse, and packet requests reverify raw source bytes even when the graph is already verified. Existing archived rendering remains bound to its saved artifacts.

Use the owned frozen `context.graph`; a separate object's insertion-order-sensitive representation must match before reuse. A changed event creates a new GraphDraft and a new batch-frozen snapshot. See the [Phase-10 design](../experiments/phase10/graph_optimization_v1/graph_context_design.md).
