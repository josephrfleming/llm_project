# Reversible case building

Cases are immutable derived views over a graph snapshot. Each records members, candidates, entities, internal edges, external boundary edges, grouping reasons, grouping version, full snapshot, revision, raw references, excluded edges, and any explicit grouping override. All events receive a case view, including isolated observations and IGNORE candidates; case existence does not escalate routing.

The policy groups event pairs when an exact hard relation exists or the sum of visible soft weights reaches 4. Same-host context weighs 2; shared user/destination/path/domain and temporal proximity weigh 1 each. Strong process lineage weighs 4. Scoped authentication-session proximity weighs 4, or 1 for incomplete identity. Destination and domain context share a relation type, so duplicate instances for the same pair do not double count. Phase-2 candidate support and routing reasons are attached to cases but do not themselves force every candidate's history into one case. Scores are engineering grouping criteria, not probabilities of a shared attack.

Connected components produce deterministic case views. Sorted traversal records each seed and the exact set of qualifying edges by which every subsequent event joined. `soc case explain` includes those paths, hard/strong relations, soft relations, evidence IDs, assumptions, missing exact process/network linkage, clock-calibration gaps, and source uncertainty.

Counterfactual analysis identifies bridges in the qualifying event-pair topology. For each bridge it reports all supporting relation IDs, individual edge removals that lower the pair below policy threshold, and resulting partitions if the pair's relations are removed together. Parallel supporting relations can make a pair bridge resistant to any single-edge removal. It is a structural diagnostic, not causal inference.

## Evolution

The journal records CASE_CREATED, EVENT_ADDED, EVENT_REMOVED, CASE_MERGED, CASE_SPLIT, CASE_RECOMPUTED, HYPOTHESIS_ADDED, HYPOTHESIS_REVISED, and HYPOTHESIS_REJECTED. Entries include sequence, previous-content hash, content-derived change ID, full resulting states, retired IDs, and an explicit reason. Replay validates hash continuity, revision progression, merge/split membership conservation, nonoverlapping active cases per snapshot, and hypothesis bindings. Persisted verification also reconstructs each historical case and validates hypothesis evidence.

```sh
soc case merge CASE_A CASE_B --reason 'Analyst provisional grouping for joint review'
soc case split CASE_ID --partitions '[["EVENT_A"],["EVENT_B"]]' --reason 'Independent activity'
soc case recompute CASE_ID --exclude-edge EDGE_ID
```

Merge retires inputs and creates a new case; it preserves an explicit override reason without inventing a hard relationship. Its explanation can show disconnected components. Split requires a complete disjoint partition, retires the original, and records crossing-edge exclusions on child views. It does not delete graph edges. Recompute derives new components from explicit members/exclusions, increments the same case ID when one component remains, and creates new IDs when it splits. By default prior exclusions persist; passing an explicit empty exclusion tuple to the API restores all relationships. The API also supports adding/removing members and recomputation against a new evidence snapshot; old states stay pinned to the old snapshot. Persisted CLI bundles each contain one snapshot, so migration across snapshots currently requires the Python API and retention of both graph artifacts.

Hypotheses bind to a particular case revision. Old hypotheses remain in history but are excluded from the current model context after recomputation. CLI recompute/split derives fresh deterministic hypotheses. Hypotheses on retired cases are preserved, not silently transferred to merged cases. No automatic winner is chosen.

There is no user authentication or multiwriter journal arbitration in this local fixture implementation. Case overrides are recorded analyst actions, not source observations.

## Phase-7 core membership

New graphs use immutable hard anchors with direct, scoped soft promotion. Old snapshots retain their weighted connected-component policy. See [correlation policy](correlation_policy.md) and [bridge explanations](bridge_explanations.md).
