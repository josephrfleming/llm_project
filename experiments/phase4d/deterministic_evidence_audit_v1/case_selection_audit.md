# Case-selection quality

Counts describe these exact fixtures, not population precision/recall. All twelve source records are potentially relevant to the frozen task's source-supported behavior/unknowns; zero selected records is demonstrably irrelevant. Potential relevance does not imply that records belong in one case. The event denominator is the enumerated frozen source inventory. Hard/soft denominators below include every graph edge, including provenance/sensor edges, not merely event-pair joins.

| Case | Selected/source | Irrelevant included | Hard packet/graph | Soft packet/graph | Hypotheses | Support occurrences / distinct events | Contradiction occurrences / distinct events | Time presented/source |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [clear_sequence](evidence_lineage/evaluation_capability_clear_sequence.json) | 3/3 | 0 | 13/19 | 6/6 | 7 | 20 / 3 | 0 / 0 | 3/3 |
| [missing_link](evidence_lineage/evaluation_capability_missing_link.json) | 1/2 | 0 | 2/8 | 0/2 | 0 | 0 / 0 | 0 / 0 | 1/2 |
| [competing](evidence_lineage/evaluation_capability_competing.json) | 2/2 | 0 | 7/11 | 2/2 | 3 | 6 / 2 | 0 / 0 | 2/2 |
| [request_only](evidence_lineage/evaluation_capability_request_only.json) | 1/1 | 0 | 2/4 | 0/0 | 2 | 3 / 1 | 0 / 0 | 1/1 |
| [weakening](evidence_lineage/evaluation_capability_weakening.json) | 2/2 | 0 | 7/11 | 4/4 | 2 | 3 / 2 | 1 / 1 | 2/2 |
| [clock_ambiguity](evidence_lineage/evaluation_capability_clock_ambiguity.json) | 1/2 | 0 | 4/10 | 0/0 | 0 | 0 / 0 | 0 / 0 | 1/2 |

All selected hypotheses, their support/contradiction link occurrences, missing categories and time records are retained unchanged in the baseline. The counts of distinct events prevent repeated support across competing hypotheses from appearing to be additional observations. The two unselected singleton cases derive no hypotheses under the existing rules; nevertheless their observations matter to fixture-wide interpretation.

Each lineage report `/excluded_graph_edges` enumerates every omitted edge, with exact IDs/support/provenance. For every selected event the graph's DERIVED_FROM raw-record edge and EVENT_FROM_SENSOR edge are not packet relationships: raw/sensor nodes are outside Case.entity_ids. This drops graph edges but not their underlying provenance: every selected observation retains its complete raw_reference. The missing_link report additionally contains the two external host/time edges below threshold. Clock_ambiguity has the excluded process event's edges; no connecting pair edge exists. Hard event-to-event relations internal to a selected case are retained, not lost.

Provenance is complete for the selected observations and replayable against raw bytes, but source coverage is incomplete in two packets. Do not use provenance completeness to claim full investigative coverage. Grouping reasons, exact identity basis nodes and external context are retained in deterministic structures but poorly exposed. No source event is malformed/unsupported; no routing exclusion occurred. Packet policy removes original_fields from members but removes no member event. Exact source disposition and per-field availability appear in each lineage inventory and information_availability_matrix.json.

Implementation anchors: `src/evidence_first_soc/local_pilot/preflight.py:prepare_artifacts`, `temporal_graph/cases.py:make_case/build_cases/qualifies`, `temporal_graph/interface.py:context`, `model_eval/packet.py:packet/baseline`. Paths after the first share prefix `src/evidence_first_soc/`.
