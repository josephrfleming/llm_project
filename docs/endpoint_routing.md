# Saved Tracee development routing

`soc endpoint route INPUT_MANIFEST --rules POLICY.json` reuses endpoint ingestion,
ProcessIndex, evaluate_open_claim → validate_claim, and raw-byte replay. It constructs
an EndpointCandidate extension of the existing Candidate, with the existing Evaluation
and RuleReference. `soc candidate show ID` and `soc candidate explain ID` verify the
endpoint bundle before displaying it. `soc endpoint replay ROUTING_MANIFEST` reconstructs
routing from preserved source bytes, collection scope, and exact rule snapshot, compares
the full output, and verifies saved case files. No response action is implemented.

The explicitly labeled development policy is: “Investigate an openat attempt whose
observed absolute pathname exactly matches a configured watchlisted pathname.”
See `tests/fixtures/endpoint-routing/watchlist.json` and
`schemas/endpoint_path_policy.schema.json`. This is a closed JSON policy extension,
not Sigma/Linux compatibility. Existing Sigma bindings require mapped Event categories
and cannot represent the native source profile without inventing events. Rule text is
never executed. The schema forbids extra keys, requires development=true and INVESTIGATE,
and limits the watchlist to 1–1000 absolute strings without NUL. CLI rule size is 64 KiB.
Unsupported profile/operation pairs produce UNSUPPORTED_RULE evaluations without alerts;
malformed policy documents fail explicitly before publication.

The only supported pair is tracee-v0.24.1-openat-numeric / openat, with the adapter's
pinned upstream revision. System-event category, scoped process identity, and valid
numeric dirfd/flags/mode plus pathname are required. Collector findings do not qualify.
The observed pathname is compared literally and case-sensitively against configured
strings: no normalization, symlink lookup, dot-component collapse, cwd lookup, /proc,
workspace context, or host identity substitution. Relative paths are unresolved, even
if extra source context exists; absolute resolution is not implemented in this profile.

One Candidate records every physical occurrence, including NO_MATCH, MALFORMED_INPUT,
UNSUPPORTED_RULE, and unresolved-path evaluations. Only MATCH produces INVESTIGATE and
an EndpointCase. A non-match produces RETAIN, not a benignness verdict. Missing/invalid
return evidence does not invalidate an otherwise established request policy match;
its OPEN_RETURNED_FD claim remains INSUFFICIENT. A validated terminal error is REFUTED
for that claim and can still route to INVESTIGATE. Nonnegative return evidence is not
itself an alert trigger. Restart/incomplete outcomes remain INSUFFICIENT. Request/identity
malformation prevents matching; no alert is manufactured. Source fields and raw locators
retain recorded scope, process context, byte offset/length, line and record/file hashes.

EndpointCandidate overrides provenance with native Locator and adds observed_operation,
outcome_claim and source_applicability (`schemas/endpoint_candidate.schema.json`). It is
an explicit extension; the historical Candidate schema is unchanged. EndpointCase
(`schemas/endpoint_case.schema.json`) reuses the one-investigate-candidate handoff pattern
with native observations rather than the historical Event-based Case. Existing graph/case
journal commands do not accept it. Cases are available in the routing manifest and as
immutable adjacent JSON files verified by endpoint replay. No cross-record grouping,
causal inference, file-object identity, authorization, maliciousness, content-access,
exploitation, or exfiltration conclusion follows. This integration has no signal-score
engine: rule_evaluations and routing_reasons explain the direct development policy;
priority 1 only marks a match. Evidence quality remains PARTIAL.

Derivation and created_at use a fixed Unix-epoch sentinel, not an acquisition or completion
time; the exact captured timestamp_ns and its meaning remain in observed_operation.
Candidate IDs bind source bundle, exact policy bytes, implementation hash and physical
record ID. Replay pins the adapter/claim/view/CLI implementation through the input and
the routing implementation separately. Rule and source snapshots are immutable local
artifacts; hashes detect changed inputs against the saved bundle, not an adversary replacing
every artifact and trust root. The original policy file need not remain available.

Live ingestion is a separate handoff: define collector/source-profile negotiation,
trusted guest/boot/collector scope delivery, custody and rotation/checkpoint boundaries,
bounded batching/backpressure, and retention/navigation of native case extensions.
No live collection or independent research episode is established here.
