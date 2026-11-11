# Excluded-event connectivity

Only two source events are excluded. Both enter normalized IR and the graph; none is prevented by routing. The complete edge payloads and IDs are in the linked lineage reports. No edge is added by this audit.

| Case | Excluded event | Primary classification | Exact existing cross-event edges |
| --- | --- | --- | --- |
| [missing_link](evidence_lineage/evaluation_capability_missing_link.json) | event_74590839d535160c51134c24a9c722bdad81176c65c9f6c3da7bedc7ee7a8826 | GROUPING_THRESHOLD_PREVENTED_ENTRY | gedge_2c406b6cf46a5733d04dbdcf74cfb17339dcc0dc043f62dc79b89b4430bdab36, gedge_eab5159c2aa1b732bc1e6f76901b6833695653429d0204bc17a270cd16f5c9d8 |
| [clock_ambiguity](evidence_lineage/evaluation_capability_clock_ambiguity.json) | event_11e2105ab5e5be65bf7c0870d8d0a5ea91486eb3004dacb4a4cfcbfc049bc221 | NO_RELATION_AVAILABLE | none |

Missing_link: SAME_HOST weight 2 plus TEMPORALLY_NEAR weight 1 is below THRESHOLD=4. These are available and constructed, so SOFT_RELATION_AVAILABLE_BUT_MISSED would be incorrect. A hard process-network relation is not available because the connection has no ProcessGuid. Existing soft edges could support external context without a membership change.

Clock_ambiguity: NO_RELATION_AVAILABLE is primary. Identical process GUID text on different machine scopes is not process identity; source/sensor equality alone is not an event grouping edge. CLOCK_UNCERTAINTY_PREVENTED_LINK is a secondary constraint on a hypothetical temporal join, not the sole selection cause. Cross-host activity remains unresolved, but host-scoped node identity itself is deliberately distinct rather than a missed exact join. Clock calibration alone does not supply a shared join key. Source-context inventory is the appropriate discovery mechanism here; extending graph relationships without additional evidence is unjustified.

No demonstrated HARD_RELATION_AVAILABLE_BUT_MISSED, SOFT_RELATION_AVAILABLE_BUT_MISSED, ROUTING_PREVENTED_ENTRY, or malformed-event loss occurs in this replay. These findings concern the six frozen fixtures only. See `temporal_graph/builder.py:build` scoped indexes/sparse pairs, `temporal_graph/time.py:compare/nearby`, and `temporal_graph/cases.py:links/qualifies` under `src/evidence_first_soc/`.
