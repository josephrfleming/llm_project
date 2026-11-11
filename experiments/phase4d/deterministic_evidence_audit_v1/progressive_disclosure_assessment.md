# Progressive disclosure

Readiness: PARTIAL. The store has stable raw-record identity, byte ranges and hashes. Packet source_reference_map links all selected events; disclosure_catalog provides field selectors. `model_eval/broker.py:request` validates case/snapshot, catalog, permissions and raw reference before reading selected fields (32,768-byte material ceiling). It does not offer full-record retrieval, nonmember event discovery, arbitrary paths, or new sensor collection. Metadata is already supplied; metadata-only requests return ALREADY_SUPPLIED. A future compact initial view is feasible using current structures, but is not built here.

Sizes below are actual UTF-8 file bytes, not tokens: original frozen packet.json (before lossless compaction), baseline.json, and source raw record bytes (excluding record-separating newlines as defined by raw references). The initial packet already contains all normalized facts. Counts do not imply that any raw field is new information.

| Case | Initial packet bytes | Baseline bytes | Source events / raw records | Case raw refs / source records | Addressable case raw bytes / source raw bytes | Broker field refs | Full-record broker ops |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [clear_sequence](evidence_lineage/evaluation_capability_clear_sequence.json) | 95852 | 82661 | 3 / 3 | 3 / 3 | 832 / 832 | 11 | 0 |
| [missing_link](evidence_lineage/evaluation_capability_missing_link.json) | 11002 | 7717 | 2 / 2 | 1 / 2 | 186 / 370 | 2 | 0 |
| [competing](evidence_lineage/evaluation_capability_competing.json) | 43970 | 37207 | 2 / 2 | 2 / 2 | 407 / 407 | 5 | 0 |
| [request_only](evidence_lineage/evaluation_capability_request_only.json) | 16965 | 12687 | 1 / 1 | 1 / 1 | 240 / 240 | 3 | 0 |
| [weakening](evidence_lineage/evaluation_capability_weakening.json) | 48734 | 42015 | 2 / 2 | 2 / 2 | 471 / 471 | 5 | 0 |
| [clock_ambiguity](evidence_lineage/evaluation_capability_clock_ambiguity.json) | 16229 | 11974 | 2 / 2 | 1 / 2 | 224 / 415 | 3 | 0 |

The twelve source records are all addressable by raw references in replayed graph inventories; ten are addressable through selected packet reference maps. Stable reference does not equal broker permission. Missing_link and clock_ambiguity each omit one raw record from the packet map. Exact references and fields are enumerated in lineage `/source_inventory`, `/graph/events`, and the frozen packet `source_reference_map/disclosure_catalog`.

A useful hierarchy is summary → event metadata → structured facts → permitted raw fields → verified full raw record. First three levels can be rendered deterministically now. The fourth exposes existing normalized-fact source fields only. The fifth needs a bounded full-record operation, explicit permissions, hash checking and untrusted-data rendering. Source EventID, MachineGuid, BootId and session/SID fields are absent from the current disclosure catalog even when graph construction used them. Do not describe the existing bounded raw arm as complete raw evidence disclosure.

For the historical delivered compact representation, `experiments/phase4b/input_budget_revision_v2/compacted/<case>.json` and `output_budget_repair_preflight_v5/requests/<case>.STRUCTURED_CASE.request.json` remain frozen; their byte lengths are reported separately below. Request bytes include the schema and wrapper and are not packet-size savings or provider measurements.

| Case | Frozen compacted artifact bytes | Frozen delivered request bytes |
| --- | --- | --- |
| [clear_sequence](evidence_lineage/evaluation_capability_clear_sequence.json) | 17746 | 25587 |
| [missing_link](evidence_lineage/evaluation_capability_missing_link.json) | 5052 | 11359 |
| [competing](evidence_lineage/evaluation_capability_competing.json) | 10690 | 17679 |
| [request_only](evidence_lineage/evaluation_capability_request_only.json) | 7577 | 14130 |
| [weakening](evidence_lineage/evaluation_capability_weakening.json) | 11855 | 18962 |
| [clock_ambiguity](evidence_lineage/evaluation_capability_clock_ambiguity.json) | 5858 | 12271 |
