# Conservative claim requirements
Strict Proposal rejects unknown fields, executable action fields and observation status. Claims have a typed predicate and subject event ID; confidence is never evidence. Packet hash plus case/snapshot prevents stale or foreign proposal validation. Citation existence is checked against case events/edges; hard edges can resolve supporting events, soft edges cannot certify observations. Raw lineage is verified at packet construction and checked again against the source map.

Registry phase4/1.0:

| Claim | Minimum support |
|---|---|
| PROCESS_OBSERVED | observed process-creation subject |
| NETWORK_CONNECTION_OBSERVED | observed network subject |
| FILE_CREATION_OBSERVED | hard PROCESS_CREATED_FILE relation supporting subject; file deletion is insufficient |
| AUTHENTICATION_OBSERVED | authentication subject |
| AUTHENTICATION_SUCCEEDED | explicit observed success; Phase-3 failure binding contradicts it |
| RETRIEVAL_REQUESTED | Phase-3 retrieval-token hypothesis supports subject |
| RETRIEVAL_COMPLETED | unavailable verified-outcome binding; rejected |
| POSSIBLE_LATERAL_MOVEMENT | authentication + process evidence yields partial support only; remote linkage unresolved |

Every claim receives SUPPORTED, PARTIALLY_SUPPORTED, UNSUPPORTED, CONTRADICTED or UNRESOLVABLE. Missing evidence is not contradiction. Contradictions come from deterministic bindings, never the model's self-assessment. Proposed hypotheses receive citation checks and require semantic review. Natural-language embellishment is outside predicate validation; every prose claim needs reviewer assessment before any usefulness/precision claim about natural language. This registry is intentionally incomplete; it does not judge universal semantics, intent or analyst usefulness.

## Phase 9 implementation

`INDEXED_V1` is available through `evidence_first_soc.claim_validation`. The current analyst CLI uses `claim_validation.pipeline.investigate`; the original `investigation` package remains byte-identical and available for historical replay. Keeping the accelerator outside that package preserves the context envelope's whole-package source hash. `claim_validation.validate_graph(..., implementation='LEGACY_PHASE5')` explicitly selects historical validation. An unknown implementation fails closed.

A `ValidationContext(packet, broker)` owns read-only predicate projections for one synchronous case/snapshot batch. Its binding includes snapshot/packet/view hashes, graph/identity/time policy versions, case revision, validator code/version and the requirement-registry hash. It builds event/edge/namespace maps once, indexes relevant hypothesis/contradiction candidates by subject, and indexes REQUIRES parents by target. Candidate lookup does not replace any final evidence predicate. A closed or stale context must be rebuilt; no case-specific satisfaction result is shared across snapshots.

Raw/provenance retrieval still executes the original broker's SHA256, metadata, stable-ID and normalized replay checks every time. No raw verification cache is enabled. The existing provenance schema is flat; recursive provenance objects and claim-dependency support are not newly accepted. Unknown, wrong-namespace and out-of-snapshot IDs retain their existing project-specific distinctions and reasons. In particular, the historical broker permits snapshot evidence as contextual evidence even when it is outside the selected display budget; Phase 9 does not narrow that visibility.

The validator is not merely an LLM guardrail. Deterministic, analyst-entered and future model claims use the same evidentiary checks. These invariants remain unchanged:

- `SCHEMA_VALID != EVIDENTIARILY_VALID`
- `IDENTIFIER_EXISTS != CLAIM_SUPPORTED`
- `PROVENANCE != TRUTH`
- `MODEL_INFERENCE != OBSERVATION`
- `REQUESTED != EXECUTED`; `EXECUTED != COMPLETED`
- `SOFT_RELATION != HARD_OBSERVATION`
- `MISSING_EVIDENCE != BENIGN`
- `ABSENCE != CONTRADICTION` without a supporting collection/source contract

Offline diagnostics:

```text
soc --data-dir <store> validate profile <case-or-snapshot-id>
soc --data-dir <store> validate compare <case-or-snapshot-id> --legacy --optimized
soc --data-dir <store> validate cache stats [--reference <case-or-snapshot-id>]
soc --data-dir <store> validate explain <claim-id> [--case-id <case-id>] [--snapshot-id <snapshot-id>]
```

Explain reports cited evidence, provenance, registered requirements, index usage and the original validation rationale. Historical diagnostics retain the recorded result and do not rewrite archived artifacts. Cache statistics without a reference describe the ephemeral lifecycle, not nonexistent persistent cache activity.

See [Phase-9 evaluation](phase9_validation.md) for exact semantic replay, stress controls, timing definitions and limitations.
