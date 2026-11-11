# Development dry-run response decisions

`soc --data-dir STORE response evaluate CANDIDATE_ID --policy POLICY.json`
verifies an existing Candidate, routing bundle, source bytes, claim evaluation and
associated Case through the existing replay path. It does not ingest telemetry.
Use `docs/development/response-policy.json` for the initial exact-path development rule.
`response show RESPONSE_ID`, `response explain RESPONSE_ID`, and
`response replay RECEIPT` all verify inputs again before displaying the full decision.

The closed policy schema selects source profile, operation, routing rule ID/version,
and REQUIRE_REVIEW. No executable text, command, target process or network action is
accepted. A verified MATCH/INVESTIGATE yields REQUIRE_REVIEW and PENDING_REVIEW.
Applicable NO_MATCH/RETAIN yields NO_ACTION. Unsupported source/rule combinations
produce NOT_APPLICABLE with a null decision. Unresolved applicable request evidence
produces INSUFFICIENT_INPUT with a null decision. Missing, malformed or non-replayable
provenance fails with RESPONSE_INPUT_INVALID; malformed policies fail schema parsing.
Neither failure is NO_ACTION. OPEN_RETURNED_FD is preserved as context, never a match
condition: even REFUTED or INSUFFICIENT outcomes can require review of a request match.

INVESTIGATE does not establish maliciousness. A SUPPORTED outcome does not authorize
an action. REQUIRE_REVIEW is not enforcement. PROPOSE_ACTION would not be authorization.
Every decision is NOT_AUTHORIZED / NOT_EXECUTED; nothing may execute. The existing
ResponseProposal contract represents a review proposal, not an executor invocation.
The disabled Executor and AnalystApproval interfaces are never called by this CLI.

Artifacts live under STORE/response/RESPONSE_ID/: exact policy.json bytes, input.json
snapshot, receipt.json. Candidate/Case, index and routing hashes, full locators, claim
references and implementation hash are bound into deterministic IDs. Policy byte or
version changes produce distinct identities; repeated identical evaluations are immutable
and idempotent. The fixed epoch timestamp is a derivation sentinel, consistent with
endpoint routing, not a creation wall-clock or action time. Replay requires the referenced
application store and current matching implementations; this is not a standalone export.
Original Candidates/Cases are never modified. Hashes detect changes relative to saved
artifacts; they do not authenticate an adversary replacing the entire trust root.

A future separate component would need authenticated, scoped, expiring human approval
bound to an exact decision, target identity and action, plus independent authorization,
revalidation, audit and failure handling. No such component or real action is implemented.
This validates response-decision integration, not IPS effectiveness.
