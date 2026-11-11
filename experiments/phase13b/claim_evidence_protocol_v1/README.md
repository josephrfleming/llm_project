# Phase 13B — Claim/evidence protocol and dataset sufficiency audit V1

**Decision: DATA_AUDIT_INCOMPLETE. Protocol is prospective, not execution-ready.**
No selected corpus has verified operation-bound independent references for all three
claims. Public corpus access and raw outcome semantics remain unresolved; this is
not a finding that those corpora lack the needed evidence. Live collection is not
yet justified or authorized by this decision.

Question: for bounded security claims under incomplete telemetry, does preserving
request/execution/outcome semantics and using claim-specific uncertainty to acquire
evidence improve justified conclusions and evidence efficiency over request-centric
representations, passive evidence and fixed retrieval?

Provisionally prioritize outcome-aware claim-directed acquisition (C′), then
telemetry-injection security–utility testing on the same corpus (B), with broader
temporal/correlation comparisons (A) later. These are research directions, distinct
from experimental arms A–D. No novelty or usefulness claim follows. The supplied
user brief summarizes the decision-oriented reassessment; no separate full
reassessment document was found in repository docs/experiments. Its unseen contents
are not claimed as reviewed.

Baseline verified: clean `phase13a/endpoint-outcome-evidence`, HEAD
`4b9247479c63d2a3d12aed8477ac5b7322d84295`. Created
`phase13b/claim-evidence-protocol`. Final commit is identified by Git history, not
embedded self-referentially. Only these six artifacts change tracked content.
Downloaded documentation/source inspection bytes stay under ignored
`build/phase13b/audit/`; no corpus telemetry or hidden episode labels are tracked.

- [Claim contracts](claim_contracts.json): image execution observed; one openat
  invocation returned a nonnegative FD; one connect invocation returned zero.
- [Query contract](query_contract.json): read-only vocabulary, provenance,
  availability, pagination, disclosure and budget semantics.
- [Experiment protocol](experiment_protocol.md): comparisons, split plan,
  measurements, existing interfaces and unresolved implementation gates.
- [Dataset audit](dataset_audit.md): inspected material, source pins, access gaps,
  references and minimum semantic adaptations.
- [Decision](decision.json): blockers, artifact/source manifest, validation and
  exactly one next action.

The task is currently close to indexed lookup. Nontrivial adaptive retrieval is
unproven. Real ambiguity, incomplete sources or relevant conflicts may create a
tradeoff; do not manufacture one by hiding indexes or adding artificial noise.
Phase 12E global uncertainty precedence, historical results, Tracee pin and adapters
remain unchanged. No endpoint–network fourth claim is needed for this bounded task.

Only protocol structure/serialization/hash/link checks and Git whitespace/scope
checks were performed. No historical tests, demos or analyses were rerun. This is
model-assisted project engineering/planning, not independent human scientific
adjudication.

```text
NEW_CAPTURE_SESSIONS = 0
LIVE_ENDPOINT_COLLECTION = NOT_TESTED
PILOT_EPISODES_EVALUATED = 0
EXPERIMENTAL_MODEL_CALLS = 0
ATTACK_EXECUTION = 0
CONTAINMENT_ACTIONS = 0
```
