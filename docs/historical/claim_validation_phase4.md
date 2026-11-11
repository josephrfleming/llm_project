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
