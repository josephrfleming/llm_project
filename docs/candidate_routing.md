# Deterministic candidate routing

Phase 2 selects normalized observations for further investigation and records why. It does not determine whether an event is malicious. All operations are local; telemetry and rule strings remain inert data.

The pipeline is Security IR → rule/temporal/prevalence/severity/disagreement signals → decomposed priority → IGNORE, RETAIN, INVESTIGATE, or INSUFFICIENT_EVIDENCE. There is one candidate per input event, including ordinary events, so selection decisions remain auditable. A candidate can cite additional input and history events. Nothing deletes or replaces raw evidence.

`routing.models.Candidate` is the authoritative typed contract; `schemas/candidate.schema.json` is generated from it. It contains:

- Stable candidate ID; supporting event IDs and entity IDs.
- Individually identified signals and six separate score components.
- Native rule matches, Sigma matches, all rule evaluations, temporal relationships, and rarity signals.
- Routing decision, deterministic reasons, priority, evidence quality, and uncertainty.
- Raw references and a deterministic derivation linking the candidate to normalized events.
- Policy version/hash, ruleset snapshot, binding version, input snapshot, and evidence-derived creation time.

Each signal includes supporting event IDs, derivation ID/version/content hash, a time span when available, and descriptive counts when applicable. Sigma signals link to evaluations carrying exact rule provenance. Resolve a candidate → signal → event in the routing bundle → event.raw_reference.raw_record_id → stored `.bin` bytes. Routing verifies both raw hashes and deterministic normalization before producing output. History events are also verified and preserved.

Candidate IDs bind the focal event, the complete sorted input/history snapshot, policy/engine hash, ruleset snapshot, binding version, and evaluator version. The input snapshot includes original provenance metadata, including acquisition timestamps. Replaying the same normalized evidence is stable; a new acquisition with different provenance is a different snapshot. Unrelated input additions intentionally change IDs in this batch design. `created_at` uses the latest supporting acquisition timestamp, never routing wall-clock time.

## CLI and replay

```bash
.venv/bin/soc --data-dir /tmp/soc-phase2 normalize tests/fixtures/routing/sysmon.jsonl --source sysmon --sensor lab
.venv/bin/soc rules validate
.venv/bin/soc rules list
.venv/bin/soc --data-dir /tmp/soc-phase2 route /tmp/soc-phase2/normalized
# Use the returned manifest path and candidate ID:
.venv/bin/soc --data-dir /tmp/soc-phase2 replay-routing /tmp/soc-phase2/routing/routing_DIGEST/manifest.json
.venv/bin/soc --data-dir /tmp/soc-phase2 candidate show candidate_DIGEST
.venv/bin/soc --data-dir /tmp/soc-phase2 candidate explain candidate_DIGEST
```

`route` accepts a directory of individual normalized JSON files, one event JSON object, a JSON array, or normalized JSONL. It requires corresponding raw evidence in `--data-dir`. Optional `--rules PATH`, `--policy FILE`, and `--history PATH` choose rule files, a typed JSON policy, and disjoint normalized history. No implicit external history is consulted.

Bundles under `data/routing/<run_id>/` contain the complete run manifest, exact rule bytes under `rules/`, and candidate case files. Writes are immutable/conflict-checked. Replay loads those archived rules and compares the complete reconstructed run, including reasons, references, IDs, and metrics. Rule, evidence, policy, implementation, or output changes fail verification. `candidate show/explain` also replay the containing run before returning data. The original implementation must remain available to replay historical versions; automatic evaluator migration is outside scope.

## Native temporal relationships

Phase-1 `correlate` supplies process/network and parent/child links. Phase 2 additionally requires valid process identities and forward ordering inside an inclusive configurable window (default 60 seconds). Authentication followed by process requires shared host and user identities. Alert/network association requires the same valid destination IP. Repeated behavior requires the same host, event type, and exact executable with at least three occurrences in the trailing window. All require the same sensor and valid timestamps. These are relationships, not attack narratives.

## Case integration and boundaries

`routing.cases.build_candidate_cases(run)` creates one `CandidateCase` wrapper per INVESTIGATE candidate. Each wrapper embeds the full candidate and a normal Phase-1 `Case`, preserving event/entity IDs, rule references, reasons, and relationship evidence. Cases can overlap and can be rebuilt or regrouped; no event ownership is assigned. The Phase-1 case model, graph behavior, and schema remain unchanged.

Default total input/history limit is 1,000 events; the policy permits at most 10,000. Rule collections are limited to 100 files. Native and Sigma correlations use bounded in-memory pair/window scans, not production streaming indexes. Large bundles and repeated history citations are intentional Phase-2 limitations. There are no model calls, containment actions, network/firewall changes, account changes, malware downloads, or command execution from evidence.
