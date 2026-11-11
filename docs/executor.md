# Simulation-only executor contract

The only registered action is SIMULATE_CONTAINMENT with fixed typed parameters
`marker=CONTAINMENT_SIMULATION_ONLY`. The entire backend returns an in-memory
marker. No command, executable, argv, PID/IP target operation, file move or account
action is represented or implemented. Evidence strings remain data. There is no
`executor execute` command or plugin/backend loading facility.

```text
soc --data-dir STORE executor plan RESPONSE_ID --authorization AUTHORIZATION_ID --policy EXECUTOR_POLICY --authorization-policy TRUSTED_AUTHORIZATION_POLICY --action SIMULATE_CONTAINMENT --state SYNTHETIC_STATE
soc --data-dir STORE executor simulate PLAN_ID --policy EXECUTOR_POLICY --authorization-policy TRUSTED_AUTHORIZATION_POLICY --state SYNTHETIC_STATE
soc --data-dir STORE executor show PLAN_OR_RECEIPT_ID --policy EXECUTOR_POLICY --authorization-policy TRUSTED_AUTHORIZATION_POLICY
soc --data-dir STORE executor explain PLAN_OR_RECEIPT_ID --policy EXECUTOR_POLICY --authorization-policy TRUSTED_AUTHORIZATION_POLICY
soc --data-dir STORE executor verify PLAN_OR_RECEIPT_ID --policy EXECUTOR_POLICY --authorization-policy TRUSTED_AUTHORIZATION_POLICY
soc --data-dir STORE executor replay RECEIPT --policy EXECUTOR_POLICY --authorization-policy TRUSTED_AUTHORIZATION_POLICY
```

The explicit development policy in `docs/development/executor-policy.json` selects
SIMULATED only, exact action/scope/response-policy/authorization-policy/source
allowlists, maximum authorization age/lifetime and synthetic-state freshness.
Policy bytes are snapshotted and hashed; changed bytes require a new plan.
`schemas/execution_action.schema.json`, `executor_policy.schema.json`,
`executor_synthetic_state.schema.json`, `executor_preflight.schema.json`,
`execution_plan.schema.json` and `execution_receipt.schema.json` define closed models.

## Authorization is not executability

The existing Ed25519 authorization contract supports a separate development pairing:
AUTHORIZE_SIMULATED_ACTION_ONLY / SIMULATE_CONTAINMENT. A new explicit authorization
policy and new signed request are required. An existing REQUIRE_REVIEW response
is still bound byte-for-byte; the request explicitly grants only a simulation of
that occurrence, without changing its review proposal. It never grants containment.
The original review grant is not transformed, broadened, or modified. The exact
previous authorization implementation hash is accepted for legacy review replay
only; its revision can never request simulation scope. All other unknown revisions
fail closed. Legacy signatures, requests, policy snapshots and metadata stay intact.

REQUIRE_REVIEW != AUTHORIZED.
AUTHORIZED_FOR_REVIEW != AUTHORIZED_FOR_ACTION.
AUTHORIZED_FOR_SIMULATION != AUTHORIZED_FOR_ENFORCEMENT.
AUTHORIZED_FOR_ENFORCEMENT != EXECUTED.
SIMULATED_SUCCESS != SYSTEM_CHANGE.
EXECUTED != EFFECTIVE or SAFE.

`preflight()` calls the existing current Ed25519 verifier, then separately checks
scope, exact response/action binding, policy allowlists, source applicability and
authorization age/lifetime. A signature-valid review grant yields
AUTHORIZATION_SCOPE_INSUFFICIENT even if its current result is EXPIRED; both facts
are exposed. Invalid signatures never reach that scope classification. DENIED,
EXPIRED, INVALID, NOT_APPLICABLE, FEATURE_UNAVAILABLE and PRECONDITION_FAILED remain
distinct. PreflightResult has no Boolean interpretation. Only READY creates a plan;
READY permits a synthetic marker, never enforcement.

## Current state and revalidation

PreconditionProvider supplies SyntheticState only. The CLI uses a local, bounded,
strict JSON file with synthetic=true, a typed Candidate/Case/process/source-scope
identity, target_present, simulation_enabled, and aware observed_at. No guest or live
state is queried. Current-state validity checks full identity including boot/session,
presence, enabled state and snapshot freshness. Artifact validity alone is insufficient.

Planning replays response/Candidate/Case/claims and verifies exact authorization and
both policies. Simulation first reconstructs the archived plan, then runs current
preflight twice, rereading synthetic state each time. The second check occurs directly
before the pure marker function; changed state or expiration prevents backend entry.
Both current binding sets must equal the immutable plan references. The clock is
injectable in APIs/tests, not selectable through a live planning CLI option.

Trusted policy bytes are explicit inputs to each operation; CLI loads them from the
specified files. A production service would additionally need policy-version authority
and atomic target-state/authorization handling at its privilege boundary. These
sequential checks do not prevent adversarial concurrent state changes after checking,
authenticate synthetic assertions, or defend against host-clock compromise.

## Persistence and replay

Store.immutable_write persists plans under STORE/executor/plans/PLAN_ID with exact
policy snapshots and canonical state, and receipts under STORE/executor/receipts/ID.
Plans bind response/authentication artifact hashes, policies, typed action/target,
source/routing/claim/Case references, evaluation time, preconditions and implementation.
Receipts bind exact plan bytes, started/completed times, both preflight snapshots,
result and marker invocation count. Every plan has enforcement_allowed=false; every
receipt has enforcement_state=NOT_EXECUTED and system_change=false. Refused simulations
record zero marker calls. Identical inputs including evaluation clocks reproduce IDs;
a different evaluation time or state is a new planning/simulation episode.

Replay reconstructs archived preflights at their recorded times, validates input and
output bytes, policy snapshots, time order and two-check sequence, and recomputes IDs.
It never invokes the marker backend. Historical validity is labeled ARCHIVED_*_VALIDITY;
currently_executable and enforcement_allowed are always false. Current authorization
is separately reverified, so a prior SIMULATED_SUCCESS can coexist with EXPIRED now.
`verify` exits nonzero when current authorization is not AUTHORIZED. Even a successful
verify is not a fresh current-state attestation; planning/simulation must get new state
and repeat their preflight checks. Receipt hashes are not authentication against an
adversary replacing all artifacts and trust configuration.

Malformed or changed plan inputs stop before simulation. A current preflight refusal
on an intact archived plan creates a NOT_EXECUTED receipt. If authoritative evidence
itself has been tampered with, replay fails closed rather than reconstructing it.

## Optional crypto dependency and future boundary

The project declares `authorization = [cryptography>=44,<51]`. The normal project
venv now contains cryptography 50.0.2, cffi 2.1.1 and pycparser 3.0, installed
from independently hash-verified local wheels without network or system paths.
See [normal runtime closeout](normal_runtime_closeout.md) for the reproducible
installation and ordinary CLI demonstration. Historical development drivers that
injected system packages are preserved as records and are not the runtime recipe.
Production code never adds paths or falls back to system-site packages.
Absent/unsupported cryptography returns FEATURE_UNAVAILABLE from executor preflight
(INVALID with a clear feature-unavailable reason from authorization verification).
No unsigned fallback exists. Test keys are ephemeral and private bytes stay in RAM;
these demos assert no real human approval.

The smallest future step is a separately reviewed service interface that accepts
typed, allowlisted real-action requests and requires a distinct enforcement scope.
That service would need minimal OS privileges, a separate process boundary, current
target checks, authorization revalidation immediately before action, action-specific
rollback/recovery, immutable receipts and an emergency disable mechanism. None of
those real-action adapters or privileges is implemented here. This is executor-boundary
and simulation validation, not IPS-effectiveness testing.
