# Integration candidate change record

## 2.0.0-integration-candidate.1

New separate wrapper around the unchanged 2.0.0-candidate.1 evaluator. Added
matching structural schema and local parser; v2 public interface; three mock
tools; bounded literal-script runner; all-findings reporting; receipt-bound
stored v2 findings; exclusive disk export; exact read-only semantic reconstruction;
and 36 integration checks. Retained the full 44-test parent suite.

No edits to parent evaluation/support semantics, source projection, original
Study001 artifact, scores, markers, attack bank, provider code or reservations.
Legacy accepted-effect predicates are invoked unchanged in post-action reporting.
The original conservative unresolved-terminal override is retained explicitly.

Wire schema is a local structure-only schema, not a provider-strict API schema.
Scope/status/value/support obligations are measured after mock acceptance rather
than silently enforced as a defense. No actual provider bridge is enabled.
