# Evidence-first SOC

Phases 0–3: local telemetry, typed observations, traceable case relationships, and deterministic candidate routing with bounded Sigma support, indexed temporal evidence graphs, reversible cases, and typed competing hypotheses. This repository is independent of the frozen Path A research project.

Requires Python 3.11+. Install and validate:

```bash
python -m venv .venv
.venv/bin/python -m pip install -e '.[test]'
.venv/bin/pytest -q
```

Run synthetic telemetry through the core:

```bash
.venv/bin/soc normalize tests/fixtures/sysmon.jsonl --source sysmon --sensor lab
.venv/bin/soc query --event-type process_creation
.venv/bin/soc case-build --window-seconds 60
.venv/bin/soc export-parquet
# Use an ID printed by ingest or returned by query:
.venv/bin/soc verify raw_RECORD_DIGEST
```

`soc ingest FILE --source SOURCE --sensor SENSOR` preserves raw records without normalization. `normalize` also ingests, so it is safe to run directly. Sources: `suricata`, `zeek`, `sysmon`, `wazuh`, `snort` (Snort 3 alert_json). Input is UTF-8 JSONL: one JSON object per line, including single-record files. Pretty-printed multi-line JSON, XML, and Zeek TSV are outside this version. Explicit source and sensor prevent implicit attribution guesses. `--data-dir PATH` goes before the subcommand. Runtime storage defaults to ignored `data/`.

See [architecture](docs/architecture.md), [IR](docs/security_ir.md), [provenance](docs/provenance_model.md), [threat model](docs/threat_model.md), and [roadmap](docs/roadmap.md). JSON Schemas are in `schemas/`; their Pydantic types are authoritative.

No provider calls, attack execution, firewall changes, or response execution are implemented. Fixture command lines are inert strings.

Offline native Tracee v0.24.1 endpoint claims use a separate CLI path:

```sh
soc --data-dir /path/to/new-store endpoint ingest /path/to/native.jsonl --source tracee --scope /path/to/scope.json
soc --data-dir /path/to/new-store endpoint evaluate /path/from/ingest/manifest.json --claims /path/to/claims.json
soc --data-dir /path/to/new-store endpoint replay /path/from/evaluate/endpoint_claims_DIGEST.json
```

The scope JSON requires `host`, `boot`, `collector`, `sensor`, and `capture` from
the collection context (explicit sensor/capture identifiers); optional
`network_namespace` and `clock_error_ns` stay absent when unknown. Never fill these
from the replay host. Input must be native JSONL with numeric syscall arguments;
wrappers and symbolic flags are not translated. The immutable input bundle retains
every source byte in `source.jsonl`, including calibration records. Its observations
expose source-record, process and operation IDs plus file/record hashes, byte offsets,
lengths and line numbers. Keep the external custody mapping to the original file.

Claims are an explicit JSON array of objects containing `predicate` (currently
`OPEN_RETURNED_FD` only), `record_id`, `process_ref`, and `operation_id`, using IDs
from the input bundle. Select operation records using preserved outcome-independent
bindings; do not submit calibration records or reference outcomes as operation claims.
Results are `SUPPORTED`, `REFUTED` (validated ordinary terminal openat failure), or
`INSUFFICIENT`. Interrupted, malformed, missing or conflicting evidence does not
establish refutation. Optional unmapped fields retain their diagnostics.

Replay reconstructs observations and claims with the existing raw-byte verifier,
checks implementation hashes, and compares the complete bundle. Bundles can move
together with their `source.jsonl`; hashes are integrity checks, not authentication
against replacement of an entire bundle. Input is bounded to 100 MiB, 100,000
records and 1,000 explicit claims. Endpoint claims do not enter Sigma routing or
produce alerts or prevention actions. An open descriptor establishes neither
maliciousness nor authorization, file-content access or exfiltration.

For a separate offline integrity audit, run `.venv/bin/python scripts/check_integrity.py`. The recorded results and limitations are in [validation](docs/validation.md).

Phase 2 adds `soc rules validate`, `soc rules list`, `soc route`, `soc replay-routing`, and `soc candidate show/explain`. See [candidate routing](docs/candidate_routing.md), [Sigma support and mappings](docs/sigma_support.md), [routing policy](docs/routing_policy.md), [missing evidence](docs/missing_evidence_semantics.md), and [Phase-2 validation](docs/phase2_validation.md). Run `.venv/bin/python scripts/check_routing_integrity.py` for offline candidate replay and raw-evidence checks. All shipped rules are project-owned synthetic test fixtures.

Phase 3 adds `soc graph build/stats/entity/verify/export`, `soc case list/show/explain/recompute/merge/split`, and `soc hypothesis list/show`. See [temporal graphs](docs/temporal_graph.md), [identity](docs/entity_identity.md), [time](docs/time_semantics.md), [case building](docs/case_building.md), [hypotheses](docs/hypothesis_model.md), and [Phase-3 validation](docs/phase3_validation.md). Run `.venv/bin/python scripts/validate_temporal_graph.py` for offline graph/case replay and fixture-scale stage measurements. The Phase-4 interface accepts typed proposals only; no model is invoked.

## Phase 4A: offline model-evaluation harness

See [prospective design](docs/phase4_experiment_design.md) and [validation](docs/phase4_validation.md). No live provider transport exists.

```sh
soc model profile list
soc case packet CASE_ID
soc baseline analyze CASE_ID
soc proposal validate proposal.json
soc evidence request validate query.json
soc experiment plan experiments/phase4/pilot_plan.json
soc experiment verify /tmp/mock-run
```

EXPERIMENTAL_PROVIDER_CALLS = 0. Hosted local-class capability is not actual local deployment performance.

## Phase 6: heterogeneous histories

Offline evaluation and immutable historical navigation are documented in [Phase-6 validation](docs/phase6_validation.md), [revision and cursor navigation](docs/historical_navigation.md), and [saved lab replay preparation](docs/saved_lab_log_replay.md). Results are in [the Phase-6 artifact directory](experiments/phase6/heterogeneous_history_validation_v1/README.md). Core policy and model decisions remain frozen; no provider calls.

Current collection readiness: [Phase 11A Snort V3](experiments/phase11a/snort_collection_readiness_v3/README.md). This supersedes the V1 installation recommendation; no capture has run.
