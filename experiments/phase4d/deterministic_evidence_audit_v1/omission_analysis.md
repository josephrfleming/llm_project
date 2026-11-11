# Exact omissions and their consequences

`MISSING_LINK_OMISSION = EXPECTED_POLICY_BEHAVIOR`
`CLOCK_AMBIGUITY_OMISSION = EXPECTED_POLICY_BEHAVIOR`

Disposition describes implementation conformance. Both omissions materially reduce fixture-wide investigation context; neither earns `DOES_NOT_MATERIALLY_AFFECT_TASK`. The selector has an architectural limitation even though the grouping code behaves as specified. No repair is made here.

## missing_link

Source `tests/fixtures/phase4/evaluation_capability_missing_link.jsonl:2` is network event `event_74590839d535160c51134c24a9c722bdad81176c65c9f6c3da7bedc7ee7a8826`, destination `203.0.113.10`, observed `2026-01-02T00:00:02Z`, host A. It lacks ProcessGuid. The retained line-1 process is `event_b9c6b87bdb8eeec3801c9569f3fe072b93ac36ff9ce5d1d0c91387cd0148ef11`, observed `00:00:01Z`, GUID `heldout-unlinked`.

Both normalize and enter `builder.build`. `local_pilot/preflight.py:prepare_artifacts` supplies no candidates and invokes no Phase-2 routing. Graph edges `gedge_2c406b6cf46a5733d04dbdcf74cfb17339dcc0dc043f62dc79b89b4430bdab36` (SAME_HOST, weight 2) and `gedge_eab5159c2aa1b732bc1e6f76901b6833695653429d0204bc17a270cd16f5c9d8` (TEMPORALLY_NEAR, weight 1) connect the event pair contextually. Neither is hard. `temporal_graph/cases.py:qualifies` requires a hard edge or total weight >=4. The score is 3. Two singleton cases are built; largest-size ties sort by full case_id, selecting the process case. Exact case IDs, provenance and edge payloads are in [lineage](evidence_lineage/evaluation_capability_missing_link.json), `/cases`, `/graph/edges`, `/source_inventory`.

The network event therefore should not be a member under the current grouping policy. This exclusion is mechanically intentional; no claim is made about an author's unrecorded intent to hide it. It is lost from the investigative view at case selection, before packet construction. `packet.py:packet` keeps every selected member; compaction cannot recover a nonmember. Existing external soft edges also do not appear in packet relationships because `interface.context` returns internal edges only.

Material effect: the selected baseline cannot report that a nearby same-host connection was observed but lacks process attribution. Showing the adjacent record as context would expose that gap without asserting the process opened the connection. Same-clock 1-second precision intervals touch, so strict order is POSSIBLY_OVERLAPPING, despite different displayed seconds. No file, authentication or outcome record exists to settle intent/completion.

## clock_ambiguity

Source `tests/fixtures/phase4/evaluation_capability_clock_ambiguity.jsonl:1` is omitted process event `event_11e2105ab5e5be65bf7c0870d8d0a5ea91486eb3004dacb4a4cfcbfc049bc221` on host A / `heldout-machine-A`. Line 2 is retained network event `event_47e298eda63229fcd078ab8de27dd1c490f0ceaeeec19f4fb6645fc0a74d0e81` on host B / `heldout-machine-B`, destination `203.0.113.11`. Both display `2026-01-02T00:00:01Z` and GUID `heldout-clock-process`.

Both normalize and enter the graph. `builder.build` scopes process identity by source/sensor and machine; identical GUID strings across distinct MachineGuid values do not unify processes. The pair shares no join index and produces no event-to-event edge. Two singleton cases result; the lexicographic tie selects the network case. Its process entity and PROCESS_OPENED_CONNECTION edge describe the process identity recorded by the network observation, not an observed host-B process-creation event. See [lineage](evidence_lineage/evaluation_capability_clock_ambiguity.json), `/graph/nodes`, `/graph/edges`, `/cases`.

Clocks are `sysmon:lab:heldout-machine-A` and `sysmon:lab:heldout-machine-B`. Both TimeEvidence records preserve precision 1 second, known_clock_offset null, offset_uncertainty 0, ordering_confidence UNRESOLVED, the default same-clock stability assumption, and source provenance. `time.compare` returns ORDER_UNRESOLVED for these different uncalibrated clocks. The numeric zero uncertainty field does not negate the null offset. Clock uncertainty is an additional barrier to a temporal link, not the sole cause of missing connectivity; even calibrated equal timestamps would not establish cross-host identity.

The process event should not be a member under current policy. Source inventory or separately labelled other-case context could expose both records without implying ordering, process equivalence, or a remote sequence. Hiding host A removes the cross-clock contrast from the analyst task. Inclusion as a single ordered timeline would be misleading; an unordered cross-clock context panel would not. There is no evidence for lowering identity or grouping safeguards.
