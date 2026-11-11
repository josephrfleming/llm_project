# Phase 0 + Phase 1 architecture

The foundation separates evidence, interpretation, and authority:

| Layer | Implemented behavior | Authority |
|---|---|---|
| Raw evidence | Exact JSONL line bytes, SHA256, source metadata | Records what arrived; does not prove sensor truth |
| Normalized observations | Typed fields and complete original JSON object | Sensor reports, including sensor alert labels |
| Deterministic derivations | Versioned normalization, scoped entity identities, evidence-backed case edges | Reproducible transformations, no intent inference |
| Statistical/model inference | Vendor-neutral interface and typed future claims only | No calls; future hypotheses must remain labeled |
| Analyst assertions | Distinct epistemic status and approval contract | No authentication or approval workflow yet |
| Response authority | Proposal, policy, approval, executor interfaces | Concrete executor always raises; no operational actions |

Data flow is file → raw store → adapter → Security IR → JSON archive + DuckDB → deterministic case → NetworkX MultiDiGraph. Schema generation uses the typed models. Future claims point to event IDs and optional fact keys; prose is not a source of truth.

Adapters cover a bounded JSON subset:

| Adapter | Mapped records |
|---|---|
| Suricata EVE | alert, flow, DNS rrname, HTTP URL/fields, fileinfo filename |
| Zeek | conn, DNS, notice, files, SSH auth_success; explicit `_path` or conservative conn/DNS field recognition |
| Sysmon JSON | IDs 1 process creation, 3 network, 22 DNS, 11/23/26 file; flat EventData or System/EventData envelopes |
| Wazuh | data.win.system/eventdata equivalents, rule-bearing generic alerts, Windows 4624/4625 authentication |

Windows Security 4624/4625 are authentication event codes, not Sysmon codes. The Windows JSON adapter accepts them where present. Raw Sysmon XML, every Wazuh integration, and all sensor release variants are outside scope. All unmapped data stays in `original_fields` and exact raw bytes. Unsupported event types become `unknown`; invalid JSON or invalid timestamps fail normalization.

Storage is single-writer local research storage. Each raw record has a `.bin` and metadata `.json`, each normalized event a JSON file, and each case a JSON file. Exclusive creation and read-only modes prevent accidental overwrites. DuckDB contains an events table with typed query columns and full JSON payload; `export-parquet` creates a replaceable analytical snapshot. Replaying normalization rebuilds the index. Case loading checks index content against deterministic replay of verified raw records. Query output and Parquet are analytical views, not independently authenticated evidence.

The CLI offers filtered, parameterized queries rather than arbitrary SQL execution. The Python API allows local DuckDB analysis. Case construction currently makes one bounded case from all indexed events; it uses pairwise matching, O(n²), and is intended for small research datasets. There is no streaming service, distributed stack, alerting daemon, or autonomous response.
