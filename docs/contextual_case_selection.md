# Contextual case selection V1

Phase 5 adds `investigation.select()` and `ContextIndex`. Phase-3 grouping, identity, clock code and snapshots are unchanged. Core membership still requires a hard relationship or a pair score of at least 4. Context is an investigation view, never a case merge or a new graph edge.

The versioned [envelope schema](../schemas/phase5_envelope.json) contains `context_envelope_id`, `case_id`, `case_revision`, `core_event_ids`, `contextual_event_ids`, `contextual_entities`, `contextual_edges`, `entries`, `deferred_event_ids`, `budget`, `selection_policy_version`, `implementation_sha256`, `snapshot_binding`, and `provenance`. Each entry holds typed retrieval and nonmembership reasons, relevance basis, original edge IDs, pair scores, ranking components, clock scope, complete identity nodes and their basis, uncertainty, strengthening requirements, and source provenance. The ID hashes the complete envelope body, including its policy, code and snapshot binding.

Supported relevance reasons are `NEAR_GROUPING_THRESHOLD`, `SHARED_ENTITY_WEAK`, `SHARED_DESTINATION`, `SHARED_USER_UNRESOLVED_IDENTITY`, `TEMPORALLY_RELEVANT_UNRESOLVED_CLOCK`, `EXTERNAL_EDGE_TO_CASE`, `EXPECTED_EVIDENCE_FOR_HYPOTHESIS`, `CONTRADICTORY_OR_WEAKENING_EVIDENCE`, `ROUTED_CONTEXT_ONLY`, and `ANALYST_REQUESTED_CONTEXT`. The last is an explicit selection interface; the automated investigation path supplies no analyst requests.

Nonmembership reasons are `BELOW_GROUPING_THRESHOLD`, `IDENTITY_NOT_ESTABLISHED`, `CLOCK_ORDER_UNRESOLVED`, `SOFT_EDGES_ONLY`, `ROUTING_STATE_NOT_INVESTIGATE`, `CASE_BOUNDARY_POLICY`, and `SOURCE_SCOPE_UNCERTAIN`. Multiple reasons can apply. The grouping safeguard and a retrieval uncertainty are distinct: an unresolved clock alone does not explain the absence of a shared identity key.

The index reuses Phase-3 host, process, user, destination-IP, domain, file-path, temporal-bucket, candidate and session postings. Additional literal host/process-GUID/user/IP/domain/path postings enable weak discovery without identity unification. Edge-support adjacency provides external context. A source/sensor inventory bucket finds potentially relevant evidence in a bounded nominal-time neighborhood. Event categories supply hypothesis-required evidence within that retrieved scope; a missing process/network counterpart is also a specific graph-gap requirement. Matching category alone does not search or include the entire dataset. Explicit authentication failures can supply weakening context, with linkage uncertainty retained.

Index construction is linear in events, index memberships and edge support. Retrieval uses postings and sparse adjacency; nominal-time membership uses binary search over sorted core times. It does not construct an all-events pair matrix. Large shared postings can still require substantial candidate work; V1 is not a production scalability benchmark.

Default display budget: 20 events, 10 per relevance category, 120 seconds of nominal time. An event consumes every applicable category quota. Strong/direct external evidence and explicit requests can survive the time boundary; weak inventory/literal discovery cannot. Time proximity alone with no specific investigative reason is discarded. All considered relevant entries remain in the envelope; the compact display includes only selected IDs. Deferred IDs remain broker-addressable, and source records outside selection also remain addressable by ID. No source deletion occurs.

Ranking sums independently stored engineering components: hard external edge 8; soft relation count; strong relation count; expected category 3; explicit weakening 3; shared scoped process/session index 2; nominal neighborhood 1. Descending sum then full event ID provides stable ties. Neither this rank nor the Phase-3 grouping score is an attack-membership probability. Reordering input tuples does not change selection.

`missing_link` now exposes network event `event_74590839d535160c51134c24a9c722bdad81176c65c9f6c3da7bedc7ee7a8826`. Its SAME_HOST (2) and TEMPORALLY_NEAR (1) edges remain soft, totaling 3 below 4. Exact edge IDs, score and raw reference are in the [bundle](../experiments/phase5/contextual_selection_v1/evaluation_capability_missing_link.json). The observation gap is resolved; a hard process/network link remains unavailable.

`clock_ambiguity` now exposes host-A process event `event_11e2105ab5e5be65bf7c0870d8d0a5ea91486eb3004dacb4a4cfcbfc049bc221`. Source-inventory proximity, literal process-GUID similarity and the missing process category justify inspection. Machine-scoped process nodes remain distinct, there is no connecting event edge, and cross-clock order remains unresolved. Its [bundle](../experiments/phase5/contextual_selection_v1/evaluation_capability_clock_ambiguity.json) retains clock scope, provenance and identity basis. Visibility resolves the omission, not temporal order or causality.

Both Phase-4D omissions remain `EXPECTED_POLICY_BEHAVIOR`; the audit found no demonstrated missed qualifying relationship.

## Phase-7 rejected core attachments

Rejected direct weak attachments retain bridge evidence and failed promotion criteria in context entries. Automatic context recovery remains incomplete and ranking remains noisy; complete raw snapshot access is a separate property. See [Phase-7 validation](phase7_validation.md).
