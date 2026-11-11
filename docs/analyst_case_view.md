# Analyst case view

For an existing published graph/journal:

```text
soc --data-dir data case list
soc --data-dir data case investigate <case_id>
soc --data-dir data case context-explain <case_id> <event_id>
soc --data-dir data case disclose <case_id> --level 2
soc --data-dir data case disclose <case_id> --level 4 --event-id <event_id>
soc --data-dir data case disclose <case_id> --level 5 --event-id <event_id> --allow-raw
soc --data-dir data case retrieve <case_id> edge_id <edge_id>
soc --data-dir data case retrieve <case_id> raw_record_id <raw_record_id> --level 5 --allow-raw
```

The command loads and verifies the current graph/journal, renders deterministic sections, and saves a content-addressed immutable investigation artifact beneath `data/investigations/`. It does not change the graph pointer or journal. Tests publish temporary graph stores and exercise every disclosure level. [Six rendered fixture examples](../experiments/phase5/contextual_selection_v1/) are checked-in review artifacts; no web application is required.

Sections show case/snapshot, why the case exists, core observations, hard relationships, soft relationships, context, active hypotheses, support, weakening, missing requirements, next checks, identity uncertainty, clock uncertainty and raw links. IDs remain complete and stable. Repeated full provenance is kept in drill-down artifacts; the text overview uses source IDs. Text and raw strings are escaped deterministically to prevent terminal control injection.

`context-explain` shows relevance basis, nonmembership reasons, original connecting edges, pair scores, threshold 4, identity/clock safeguards and concrete strengthening requirements. It reports whether a candidate was deferred by budget. It does not propose reducing the threshold. A nonselected source record remains inspectable through `retrieve` even when context-explain has no selection explanation.

Historical investigation replay uses `investigation.replay.replay(saved, graph, case, hypotheses, store)` with the original graph, case revision and raw store. It regenerates and compares envelope, reasons, ranking, suggestions, graph and validation byte-for-byte. A changed source, snapshot, policy or implementation rejects replay. The CLI currently selects the current graph journal; historical graph navigation is an API operation. Analyst-requested selection is interface-only and is not populated in automated bundles.

## Phase-7 boundary audit

Case explanations now expose fixed hard anchors and rejected bridge criteria. Context explanations answer why evidence is visible without core membership. See [bridge explanations](bridge_explanations.md).
