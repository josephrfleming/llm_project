# Temporal evidence graph — Phase 3

The pipeline is normalized Security IR → verified Phase-2 candidates → indexed entity/event graph → typed hard and soft relations → reversible cases → competing hypotheses. Everything runs locally and deterministically. No model, command interpreter, containment executor, firewall integration, or graph server is introduced.

`evidence_first_soc.temporal_graph` is separate from the historical correlation and candidate-case builders. Existing Phase-1/2 artifacts and schemas keep their semantics. The low-level `build(events, candidates, store=...)` verifies normalized events against raw replay and candidate evidence references; callers must obtain candidates from verified Phase-2 routing. The CLI does this automatically and archives the full routing run and rule bytes. `soc graph verify` also replays that upstream run.

Node types: EVENT, HOST, PROCESS, USER, IP_ADDRESS, DOMAIN, FILE, AUTH_SESSION, CANDIDATE, CASE, HYPOTHESIS, SENSOR, RAW_RECORD. Every node carries a deterministic ID, identity basis, strength, evidence IDs, derivation, assumptions, and complete raw references. CASE and HYPOTHESIS nodes are materialized by `graph export`; the underlying observation graph stays unchanged.

Hard relations include OBSERVED_ON, PROCESS_PARENT_OF, PROCESS_OPENED_CONNECTION, PROCESS_CREATED_FILE, USER_AUTHENTICATED_TO_HOST, EVENT_FROM_SENSOR, DERIVED_FROM, CANDIDATE_SUPPORTED_BY, SAME_PROCESS, and derived CASE_CONTAINS. Hard means exact under the declared source/identity contract, not independently established truth. Only Windows event 11 creates a PROCESS_CREATED_FILE relation; deletion records do not. Only event 4624 creates USER_AUTHENTICATED_TO_HOST. Process/network and parent joins require exact process identity for hard cross-event edges; uncertain host scopes yield SHARED_PROCESS_LINEAGE instead.

Soft relations include SAME_HOST, TEMPORALLY_NEAR, POSSIBLY_SAME_SESSION, SHARED_DESTINATION, SHARED_USER, SHARED_PROCESS_LINEAGE, and POSSIBLY_RELATED. Hypothesis support/contradiction edges have HYPOTHESIS status and cannot become observations. Pydantic validation rejects hard heuristic edges, soft observed edges, and hypothesis node/status mismatches.

Every edge includes its ID, relation, endpoints, supporting events, derivation/version, epistemic status, hard/soft classification, categorical strength, time evidence, raw provenance, assumptions, and visible engineering weight. Cross-event edge IDs include the snapshot because changed time/identity policies change their interpretation. Entity IDs depend on identity basis and scope; event IDs retain Phase-1 identity.

## Indexed construction

Indexes cover host, process, user, destination IP, domain, file path, time bucket, candidate ID, and authentication session. Within identity indexes the builder orders observations and compares adjacent entries, deduplicating event pairs across indexes. Parent GUID lookup uses the scoped process index. Time buckets are available for querying; actual proximity checks use clock-aware metadata. The builder does not emit every pair in a dense bucket. Non-adjacent soft links can consequently be omitted; this is a deliberate sparse policy, not a complete relationship enumeration.

With fixed index count, sparse adjacency costs O(n log n + J + L), where J is matching parent-index output and L includes emitted edges, entity/candidate support references, and serialization volume. Parent GUID fanout can still be quadratic within a pathological single identity. Candidate/history provenance can also be large. Shared-node provenance accumulates in sets and is materialized once. Grouping builds adjacency once and uses support indexes to materialize cases, avoiding an event-population scan per case. Dense candidate supports and output size remain limits. Counterfactual explanation copies the case topology per bridge to list partitions and can be quadratic for a long chain.

The Phase-2 engine still has quadratic routing/correlation paths and its 1,000-event default bound. Phase 3 replaces case matching downstream; it does not make the whole pipeline linear. See the measured stage timings in [phase3_validation.md](phase3_validation.md).

## CLI and artifacts

```sh
soc --data-dir /tmp/soc-phase3 normalize tests/fixtures/temporal/A_clear_sequence.jsonl --source sysmon --sensor lab
soc --data-dir /tmp/soc-phase3 graph build /tmp/soc-phase3/normalized
soc --data-dir /tmp/soc-phase3 graph stats
soc --data-dir /tmp/soc-phase3 graph verify
soc --data-dir /tmp/soc-phase3 graph entity ENTITY_ID
soc --data-dir /tmp/soc-phase3 graph export
soc --data-dir /tmp/soc-phase3 case list
soc --data-dir /tmp/soc-phase3 case show CASE_ID
soc --data-dir /tmp/soc-phase3 case explain CASE_ID
soc --data-dir /tmp/soc-phase3 case recompute CASE_ID --exclude-edge EDGE_ID
soc --data-dir /tmp/soc-phase3 hypothesis list CASE_ID
soc --data-dir /tmp/soc-phase3 hypothesis show HYPOTHESIS_ID
```

`graph build` accepts `--routing-manifest` to reuse and verify a Phase-2 run, including its history, and `--time-evidence` for a JSON event-ID → TimeEvidence mapping. Raw records must already exist in the selected store. CLI mutations verify the bundle before revising it.

`graphs/<snapshot_id>/graph.json` is immutable canonical JSON. Content-addressed journal JSON and view JSON retain every published revision; `graphs/current.json` is an atomically replaced working pointer. `routing.json` locates the archived Phase-2 manifest. JSON uses sorted keys, IDs, and collections; runtime measurements never enter deterministic snapshots. There is no GraphML authority or export in this phase.

Inspection is available after code changes. Explicit verification rebuilds and fails on implementation drift rather than pretending to reproduce older algorithms. Use the recorded commit/source hash to run historical semantics. Absolute routing-manifest paths need restoration when relocating a store. The pointer supports one local writer; concurrent writers and crash recovery beyond atomic pointer replacement are not implemented. Old snapshot directories and journals can be inspected directly, but there is no historical-selection CLI yet.

## Phase 10: snapshot-bound acceleration

Graph construction now executes the unchanged historical algorithm using the current validated model constructors, eliminating whole-graph dump/revalidation. Graph IDs, identity/clock semantics, hard/soft edges and provenance are unchanged.

Use `GraphContext.from_events(..., store=store, policy=...)` to build one authoritative frozen snapshot. Pass its `graph` and `graph_context` to deterministic investigation. `GraphContext(graph, store)` verifies a stored graph before reuse. Canonical nodes and edges are shared; packet materialization retains the original expanded schema. Every packet still rereads and verifies raw evidence. An insertion-order-sensitive binding supplements canonical hashes because legacy source-field arrays preserve fact dictionary order.

See [design](../experiments/phase10/graph_optimization_v1/graph_context_design.md) and [validation](phase10_validation.md). Batch replay remains authoritative; GraphDraft only prepares new revisions and validates asserted relations against batch output.
