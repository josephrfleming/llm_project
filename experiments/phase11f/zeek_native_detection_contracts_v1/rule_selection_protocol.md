# Pre-real-evaluation selection protocol

Select exactly six RESEARCH_TEST_RULEs, one per explicitly mapped native source type. Conditions use a controlled high destination port, reserved invalid-domain names, a controlled HTTP path and a synthetic MIME marker. These are field-contract probes, not production detections. No private capture values inform selection. No real-data match is required.

Freeze rule YAML, rule IDs, contracts, mappings, required fields, predicates and independently specified synthetic records/expectations in a SHA256 manifest before any real rule evaluation. Runtime verifies the freeze. Never change frozen conditions based on real results. Any later rule change requires a successor version. Case-insensitive string comparison follows the existing bounded Sigma evaluator. No count rule: its current host-grouped semantics do not fit Zeek; behavioral aggregation is deferred.

Phase-11C native types and mapped facts remain unchanged. The existing bounded Sigma parser/AST is reused with a local native field registry, without mutating historical module globals. No new Sigma operators. The typed applicability states are reused from Phase 11D, with explicit native source/family/event gates before field checks.

The integration subclasses the unchanged Phase-11E executor. It runs the baseline route first, then stores native rule results and integrates the existing maximum rule_signal weight (5) without stacking matches. Baseline uncertainty remains; applicable missing or malformed required rule evidence adds uncertainty. Existing threshold 5 and all other weights remain unchanged. Candidate/routing output is rebound before inherited graph/case finalization. Rule matches add no incident edges.

All six source meanings are supported by the committed Phase-11C contract and corresponding installed Zeek 8.0.6 definitions. No new capture, attack, external lookup of logged values, inference call or containment occurs. Real execution begins only after freeze and synthetic validation.
