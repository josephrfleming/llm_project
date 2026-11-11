# Next-phase capacity assessment — design only

WHOLE_HISTORY_INCIDENT_REPLAY = NOT_EVALUATED_CAPACITY_LIMIT. The 10,000-event guard is unchanged. Replaying the historical 50 batches supports an applicability-input comparison; it does not evaluate global routing, graph or incident semantics.

Recommended next architecture: a disk-backed, snapshot-bound execution pipeline with bounded routing windows and incremental graph/case state. This is one proposed direction, not implemented behavior.

1. Persist validated raw/native identities, rule applicability, time/identity indexes and execution checkpoints. Reuse source-reference postings for source views; do not turn those references into incident anchors.
2. Define streaming routing equivalence per rule. The event-count fixture needs inclusive trailing-window, host/sensor scope, missing/malformed-member and out-of-order semantics. Rarity needs explicit historical inventory counts. Specify how late data revises prior decisions before choosing watermarks; do not rewrite event timestamps or assume a precise capture duration.
3. Store graph adjacency and policy inputs on disk, with explicit relation allowlists and bounded candidate generation. Retain identity/clock safeguards and ANCHOR_GATED_SOFT_PROMOTION's immutable hard anchors, bridge veto and direct support requirements. Prove that external source nodes cannot merge cases.
4. Design incremental case construction and revision journals against a complete-snapshot reference implementation on smaller fixtures. Cross-partition anchors and competing joins must resolve consistently. Source-link partition invariance alone is insufficient.
5. Reduce repeated snapshot materialization only after defining content hashes, raw replay validation, cache invalidation and cursor binding. Historical candidate IDs include input/rules/policy snapshots; incremental identities and revisions need an explicit successor contract rather than silently changing old IDs.
6. Enforce actual process-memory and disk budgets with admission control, measured high-water marks, checkpoint/resume and fail-closed capacity states. A limit must not be raised merely because one capture completes. Measure graph/case state, provenance, deferred-context materialization and retained snapshots independently.

Validation gates: synthetic equivalence and adversarial partition/ordering tests within the existing capacity; profiling on already authorized development input; failure/recovery and stale-snapshot tests; then a separately justified whole-history run with a declared memory ceiling. Keep old full-input rejection and batch-local results intact. No detection efficacy or provider-comparator claim follows from capacity success.
