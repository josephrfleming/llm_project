# Deterministic correlation policy, Phase 7

SOFT EVIDENCE MAY JUSTIFY CONTEXTUAL VISIBILITY WITHOUT JUSTIFYING CORE CASE MEMBERSHIP.

New `soc graph build` commands default to `ANCHOR_GATED_SOFT_PROMOTION`, version `correlation/7.1.0/ANCHOR_GATED_SOFT_PROMOTION`. Use `--correlation-policy CURRENT_BASELINE` for historical weighted connected components. Loading a saved graph never changes its policy. Python callers explicitly bind a historical graph with `correlation.policies.bind(graph, policy)` before `build_cases`.

The selected policy starts with exact, source-supported event-to-event hard components. Components with at least two events are immutable anchors. A singleton can join only with direct support to an original anchor member, on the same scoped host, with engineering score at least four. Within a relation family only the strongest weight counts. Attachment to more than one anchor is ambiguous and remains contextual. Soft evidence cannot join two established hard components. A promoted member never becomes an anchor. Singleton cases remain legitimate observations, not reconstructed episodes.

The graph's sparse adjacency can omit direct support to a hard anchor when unrelated events intervene. Phase 7 materializes same-host, same-clock, nearby direct joins using the existing host index and 60-second graph window. It preserves their soft status and provenance. These joins include host (2), temporal (1), scoped user index (1), and scoped destination (1). The candidate policies also consume existing soft session/lineage edges; a session edge remains heuristic even when its session identifier is exact. Numbers are transparent engineering rules, not estimated probabilities.

Relation families are TEMPORAL, HOST, USER, DESTINATION, PROCESS_LINEAGE, AUTH_CONTEXT, HYPOTHESIS_REQUIREMENT, and CANDIDATE_SIGNAL. Exact process and principal identifiers are high-specificity observations; username strings are low/medium specificity, time buckets low specificity, and destinations/domain names context-dependent. Candidate support proves derivation; it does not establish that all supported events belong in one core. Neither routing state nor synthetic labels participate in grouping.

Soft cross-host attachment is rejected. Existing exact event relations may connect hosts only to the extent that the underlying graph actually supports them. This release does not invent a cross-host identity or authentication binding from a username, address, session hypothesis, or timestamp.

`HARD_BACKBONE`, `MULTI_SIGNAL_PROMOTION`, and `BRIDGE_VETO` remain explicit experimental choices. The first permits no soft promotion. MULTI_SIGNAL requires HOST and TEMPORAL families and score three; BRIDGE_VETO requires score four, multiple families, and AUTH_CONTEXT or PROCESS_LINEAGE. All use fixed hard anchors and veto ambiguous attachment. They are not automatic fallbacks.

Historical graph/grouping code is preserved byte-for-byte in `correlation/historical_v3`. The public graph builder executes that implementation and converts its typed result. Revised snapshots additionally bind the policy implementation hash and all added anchor edges. Event IDs, old snapshot IDs, and old grouping semantics remain replayable. Ground-truth ledger version and history bindings live in evaluation artifacts, outside operational graphs.

See [Phase-7 validation](phase7_validation.md) for the measured tradeoff and remaining limitations.
