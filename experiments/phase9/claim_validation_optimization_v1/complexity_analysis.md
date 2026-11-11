# Validation work

Let E be snapshot events, R snapshot relations, C claims, N claim-graph nodes, A claim-graph edges, M missing requirement edges, and Q cited/provenance references. Let B be expanded packet bytes and K the total selected predicate candidates.

Legacy validation constructs a complete visible event serialization, source-reference map, and hard/soft relation view per claim, then canonicalizes/hashes the whole view twice. Phase-4 validation rebuilds event/edge/namespace indexes on every invocation. Its dominant cost is O(C(E + R + B)). Missing requirement resolution scans all A edges M times, O(MA).

The indexed batch builds the shared view and lookup maps once, O(E + R + B), retains O(E + R) derived lookup entries, and evaluates claims against bounded subject candidates. Missing requirement parent indexing costs O(A), followed by actual parent visits. Total work is O(E + R + B + N + A + Q + K), apart from unchanged claim-specific set construction and source verification. Evidence and provenance arrays still have to be read; indexing does not remove their size lower bound.

Raw I/O, SHA256, metadata deserialization and normalization remain proportional to actual retrievals Q and raw record bytes, including repeated references. They are reported separately. This is intentional preservation of mutable-source detection, not an undocumented cache.

There is no per-claim full scan of all claims, all provenance records, or all contextual evidence in the original code. Broker event, edge and raw IDs were already indexed. Case membership checks do rescan case members during retrieval and remain unchanged in the preserved broker. Packet construction replays the full graph once before validation; that separate work is outside this optimization.

Subject candidate indexes narrow file-creation hard relations, authentication contradiction supports, and retrieval-request hypotheses. The original final predicate remains in each narrowed search. No absence-derived contradiction is added. Claims/hypotheses cannot recursively confer observed status on one another.
