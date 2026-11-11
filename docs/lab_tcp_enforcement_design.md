# Design: one reversible namespace-local TCP denial

Status: DESIGN ONLY; separate implementation and live-test approval required.
No code, schema, key, policy enrollment, guest operation or enforcement is supplied
by this document. Local inspection only; nftables/guest capabilities remain unverified.

## Inspected baseline and compatibility

Read `build/dev-normal-runtime-closeout-002/CLOSEOUT.md`, the actual response,
authorization and executor modules, and `docs/authorization.md` / `docs/executor.md`.
The closeout records 210 passed, zero skipped with venv-local Ed25519 dependencies;
that campaign was not repeated. No applicable AGENTS.md was found in the repository
or inspected ancestor locations.

`policy/response.py` creates immutable REQUIRE_REVIEW decisions with Candidate/Case,
routing, claim and provenance hashes. `policy/authorization.py` currently accepts
only review/simulation scope-action pairs and verifies signed request hashes using
Ed25519, explicit trust policy, aware times and a closed verification result.
`policy/executor.py` accepts only SIMULATE_CONTAINMENT and synthetic state; its plans
are necessarily non-enforcing. `policy/__init__.py` also has legacy Boolean
AnalystApproval and DisabledExecutor abstractions: neither is an authority for this
action. Reuse canonical JSON, identity(), exact byte hashes, immutable snapshots,
response evidence replay and Ed25519; do not reuse a Boolean approval.

Preserve every historical artifact and schema interpretation. Introduce a versioned
lab-action proposal and enforcement-request contract, within the existing policy
modules, with explicit dispatch by version. Do not loosen simulation models to
accept real operations or change old signature meanings. Existing implementation
hash pins require a reviewed compatibility strategy before editing authorization
code: preserve prior review/simulation reconstruction semantics, never grandfather
old scope into enforcement. A future helper deploys reviewed verifier code from a
controlled release, not imports from this working tree.

## One action and enrolled isolation

Closed action: `LAB_DENY_NEW_TCP_ENDPOINT_V1`.
Distinct approval scope: `AUTHORIZE_ONE_LAB_TCP_DENIAL_V1`.
Development-only scenario: `development.namespace-tcp-denial.v1`.
This is an operator-configured test association, not a network-threat inference.
The old harmless openat Candidate can be cited as historical integration context;
it supplies no target authority or justification. The scenario must create a NEW
exact action proposal/response revision referencing the selected Candidate/Case
and operator scenario snapshot. Never reinterpret REQUIRE_REVIEW or
SIMULATE_CONTAINMENT as this proposal.

Only this parameter record is permitted (strict types, unknown fields rejected):

| Field | Fixed value / binding |
|---|---|
| action_type | LAB_DENY_NEW_TCP_ENDPOINT_V1 |
| target_id | service-enrolled `lab-tcp-loopback-001` |
| protocol / address_family | TCP / IPv4 |
| destination_address / destination_port | 127.0.0.1 / 18080 |
| duration_seconds | integer 10; first contract has no alternative duration |
| namespace_instance / enrollment_sha256 | exact service-created instance UUID and enrollment bytes hash |
| guest_boot_id | observed current guest boot UUID, enrolled and signed |
| firewall_template_sha256 | reviewed fixed table/chain/set template identity |

Control endpoint: 127.0.0.1:18081 in the SAME namespace. Harmless server accepts a
connection and returns a fixed test greeting. Dedicated unprivileged client/server;
no capture workload, telemetry collector or external service. Namespace contains
loopback only, no veth, physical interface, default route or externally connected
socket. Servers bind IPv4 explicitly; IPv6 is outside this action and no IPv6 target
listener is allowed in the fixture. Do not claim IPv6 denial. Existing established
connections are intentionally unaffected: only initial SYN without ACK to the exact
IPv4 destination/port is denied. Retransmitted initial SYN remains denied while the
block exists; a fresh client socket must be used for each observation.

Enrollment is an administrative setup operation outside request processing. A
service-owned enrollment records boot UUID, namespace instance UUID, kernel namespace
identity (nsfs device/inode plus retained reference), fixed endpoints and firewall
layout. Namespace name `efs-lab-tcp-001` is an administrative label only. The helper
resolves a pinned namespace reference from its protected registry, verifies it is
not the guest management namespace, checks boot and layout and holds the opened
reference throughout the operation. Never resolve a request path/name or trust a
JSON identity without this lookup. Deleting/recreating a named namespace invalidates
its enrollment; a new boot requires explicit new enrollment and approval. Namespace
inode reuse alone is not enrollment. No caller-selected address, namespace, executable,
argv, path or firewall object is allowed.

The exclusively owned IPv4 nftables table `efs_lab_tcp_v1` exists only in this
namespace. Its fixed output-hook chain has an accept default and one exact initial-
SYN match against a timed endpoint set `blocked_endpoint`; a match drops the packet.
Only the one tuple can be inserted. The table, hook priority and rules are enrolled
as a template, inspected for drift and exclusivity. No dynamic packet-path set
updates or timeout refresh; control traffic never matches. Actual tuple/set support,
loopback output behavior and hook priority must be verified on the guest before the
live test. Do not fall back to broad rules if unsupported. Object names derive from
controlled constants, not evidence. No rule touches Arch networking, guest management
namespace, SSH, 192.168.122.250, routes or unrelated tables/policies.

Isolation assumes trusted guest kernel, host hypervisor, privileged administrators,
trusted enrollment and no namespace descriptor/interface manipulation by another
privileged actor. Network namespaces share the kernel and are not a root-compromise
boundary. Capability confinement and pinned references reduce accidental reach;
they do not protect against malicious guest root or a compromised kernel.

## Proposal, signature and trust origin

The new immutable proposal contains exact action parameters, enrolled target hash,
scenario mapping hash, Candidate/Case/source/routing/claim references and hashes,
response-policy snapshot, executor-policy bytes/hash and enrollment version. Source
boot/session provenance and target guest boot are SEPARATE bindings; an old captured
source boot cannot stand in for the current namespace boot. All are signed directly
or transitively through the exact request hash. The request additionally contains
nonce, approval expiration ceiling, latest_start_at and required cleanup deadline.
The signature covers APPROVE or DENY, exact proposal/response hash, request hash,
action, scope, trusted authorization-policy hash and issued_at/expires_at.

Reuse Ed25519 and canonical/domain-separated signed bytes; give the new contract an
explicit version/domain so old payloads cannot parse as enforcement approvals. An
actual operator independently reviews action, scenario association, protected target
fingerprint, both policy hashes, deadlines and expected restoration, then signs the
exact canonical request-bound payload using a separately controlled signing tool.
The receiver never signs or receives a private key. No real key/trust policy is
created here and this document claims no approval.

Future guest helper obtains trusted approvers, active policy versions, enrollment
and executor policy from administrator-controlled local configuration. Client
snapshots must MATCH those bytes; cannot replace them. Existing Arch CLI --policy
inputs remain operator-selected inputs useful for offline review, not privileged
trust roots. Copy only bounded data artifacts into helper-controlled storage;
reject path traversal, symlink tricks, unknown fields, oversized files and mutable
inputs. Review/simulation scopes, DENY, expired, unknown key, changed response,
changed policy or target all fail before any kernel mutation. Signature-valid,
CURRENT-AUTHORIZED, target-valid and action-permitted are distinct recorded facts.

## Minimal one-shot privilege boundary

Arch/application: unprivileged artifact production, evidence replay, explanation,
external signing, offline verification. Guest test servers/client: unprivileged
inside the enrolled namespace. No Codex session, whole application or user-writable
Python venv runs as root.

Propose one administrator-installed, local one-shot helper with a bounded data
request on stdin and structured receipt on stdout, no network listener, plugin
loading or shell. Public verbs are only apply-this-action, inspect/reconcile, and
remove-owned-block/disable; none accept commands or arbitrary selectors. Every apply
invocation carries one request. Dedicated code and dependencies/configuration are
owned and deployed independently from this repository. Verify outside the privileged
mutation section; then reread/revalidate controlled snapshots and current permission
inside the target lock immediately before mutation. Use structured kernel/netlink
operations for the single fixed template, not shell-command interpolation.

Initial namespace enrollment/joining and protected journal access require separate
administrative provisioning. A small reviewed bootstrap may need privilege to join
the pinned namespace; constrain subsequent networking capability to that namespace,
drop unneeded privileges and prevent returning to management namespace. The exact
capability/drop mechanism, helper language/build and deployment packaging are
unresolved review gates, not a recommendation to run this Python project as root.
One-shot invocation avoids a general remote-command daemon. A local restart/recovery
invocation and administrative emergency control suffice; remote transport is outside
this design and needs separate approval if later desired.

## Time, revalidation and one-use state

Approval lifetime at most 120 seconds. Latest permitted start is no later than
issued_at + 60 seconds and strictly before expires_at minus 15 seconds. Block duration
is exactly 10 seconds. Cleanup/restoration deadline is application-commit time +
15 seconds, never later than approval expiry. Final preflight requires this full
budget still available. If the helper cannot commit inside its checked budget, refuse;
measure request/ack bounds and reconcile rather than retry uncertain application.
Use aware UTC for signature windows, monotonic/boot-bound deadlines for local duration,
and kernel timeout for the actual element. Clock rollback/discontinuity fails closed;
no protection against privileged clock/kernel compromise is claimed.

Prefer a native timeout set element installed in a single transaction, with timeout
10 seconds and no refresh path. Semantic requirement: it stops matching no later
than 10 seconds after insertion (physical garbage collection may be later). Confirm
these semantics on the actual kernel/nft version before testing; if unsupported,
stop rather than substitute Python sleep/deletion. Explicit deletion can restore
sooner. Packet traffic, caller disconnect, duplicate request or helper restart cannot
refresh lifetime. An overdue acknowledgement or uncertain commit is UNKNOWN, not
permission for reinsertion. Action must end before approval expiry; expiring approval
never authorizes a new application or extension. The 5-second cleanup margin is a
test/recovery deadline, not proof of availability under host failure or suspension.
Suspension/clock anomaly aborts the test and requires reconciliation on resume.

Under a service-owned per-enrollment lock, revalidate all exact bytes, current trust
policy, signature, scope, current time, boot, namespace identity, template, target
listeners, absence of conflicting element and emergency-disable status. Snapshot
validity is not current target validity. Persist/fsync a write-ahead INTENT containing
single-use key (request ID + authorization ID), action hash, original deadlines and
boot/namespace/object identities BEFORE mutation. Fsync durable state transitions
and immutable receipts; Store.immutable_write alone is not a crash-safe one-use ledger.
The bounded ledger belongs to this action's helper, not a new IAM/case system.

Identical redelivery returns existing outcome or reconciliation state; never inserts
again, refreshes a timeout or creates another start. Concurrent identical requests
serialize; only the first reservation may commit. A different request while this
target has an active/reserved/unknown operation returns CONFLICT. A later deliberate
test requires a fresh signed request after restoration; never silently supersede.
Historical replay is read-only, cannot reach apply or reset consumed state.

Crash after insertion before receipt: journal remains INTENT/UNKNOWN. Reconcile the
exact owned element, remaining timeout, template and original deadline against the
journal. Present matching element => RECOVERED_ACTIVE with deadline unchanged; do
not refresh. Absent element => NO_ACTIVE_BLOCK, application/effect history UNKNOWN
unless other durable evidence proves it; mark the request consumed regardless. It
could have expired or never applied. Unexpected content => UNKNOWN_CONFLICT, inhibit
new application and require controlled cleanup/operator review. Never infer success
from absence, never automatically retry INTENT. Crash before insertion may consume
approval without applying; availability is sacrificed rather than risk duplicate
mutation. No universal exactly-once claim. Boot change removes namespace/firewall
state; old approvals/enrollments are invalid and old intents close as BOOT_CHANGED
with historical application outcome retained/unknown.

## Rollback, disable and receipts

Recovery is a distinct remove-only capability under controlled administrator policy,
not reuse of an expired enforcement approval. Delete only the enrolled set element
for the recorded active request, verify it is absent and leave unrelated objects
alone. Normal expiry needs no running helper. For namespace teardown, administrator
may remove only this exclusive table after identity/ownership verification; never
flush a ruleset. A durable emergency-disable latch denies new applies, drains/removes
this owned block under lock and requires explicit administrative re-enable. If
ownership/template cannot be established, report UNKNOWN and escalate; do not guess
which unrelated object to delete. Disable must survive helper restarts.

Receipts reuse canonical hashes, immutable IDs and linked request/policy/proposal/
plan/input snapshots. Add versioned action-specific states: REFUSED, RESERVED,
APPLIED, UNKNOWN, RECOVERED_ACTIVE, NO_ACTIVE_BLOCK, RESTORED, RESTORATION_UNCONFIRMED.
Record kernel object/template identity, journal transition sequence, observed timeout,
boot, commit/ack bounds, start/end/recovery times and separate effect evidence refs.
APPLIED means mutation independently read back, not connection denial observed.
An enforcing receipt must truthfully record attempted/confirmed system change;
never use SIMULATED_SUCCESS or false system_change to describe a real mutation.
Existing simulation receipts stay NOT_EXECUTED/system_change=false. Authorization
artifacts are not mutated to record execution. Recovery and observation are new
immutable receipts linked to the same logical action, not edits to history.

## Finite future effect test

One authorized action, one enrolled namespace, no external destinations. Before
application, obtain successful fresh connections/greetings at target and control;
record client monotonic/UTC times and fixture identities. Keep one existing target
connection to document its explicitly unaffected behavior. After independent object
readback, attempt two NEW target connections using fresh IPv4 sockets and a 1-second
connect timeout inside the active interval; record actual connect result and timeout.
Check the control endpoint with the same client and deadline during that interval.
Capture bounded server accept logs and owned rule counter delta as supporting data,
not substitutes for client observation. Failure before confirmed application or
outside the interval is inconclusive. A refused client connection, stalled server
or missing greeting is not automatically firewall effect.

After element expiry/explicit rollback and readback of absence, require two successful
fresh target connections/greetings and a successful control connection by the cleanup
deadline. Client/server logs are independent of the helper's command result and
receipt. Distinguish authorization accepted, mutation applied, effect observed and
restoration confirmed. Any mismatch stops further application; preserve records and
perform remove-only recovery. Baseline/control failure invalidates this experiment.
Only IPv4 initial-SYN denial at 127.0.0.1:18080 is tested, not active-connection teardown,
all address families, endpoint isolation, IDS accuracy, safety or effectiveness.

## Compact acceptance matrix (future work, not run)

| Case | Mode | Required result |
|---|---|---|
| Exact current enforcement approval | Offline verifier + later single live apply | READY only with service policy, enrolled target and full time budget |
| Fresh valid review / simulation approval | Offline | SCOPE_INSUFFICIENT; zero mutation calls |
| DENY / expired / signature or artifact tamper | Offline fake clocks/data | Distinct denial/expiry/invalid; zero mutation calls |
| Caller key/policy substitution, inactive policy | Offline | INVALID/TRUST_POLICY_MISMATCH despite valid foreign signature |
| Wrong boot, reused namespace name, wrong enrollment/endpoint/template | Offline providers | TARGET_INVALID; namespace reference cannot be client-selected |
| Expiry/policy/state change between plan and commit | Offline injectable clock/state | Final preflight refuses; no backend call |
| Identical/concurrent redelivery | Offline ledger with interleavings | One reservation/commit maximum, same logical outcome, original deadline |
| Conflicting active/reserved/unknown request | Offline | CONFLICT; no replacement/refresh |
| Crash before commit / after commit before receipt | Offline fault injection | Consume + reconcile; no auto-retry; explicit unknown history |
| Unexpected owned object / missing journal / boot change | Offline | Inhibit applies; reconcile/BOOT_CHANGED, no broad cleanup |
| Native timeout, caller/helper disappearance | Later namespace live check | Element ceases matching without user-space cleanup; deadline not extended |
| Explicit rollback and durable emergency disable | Offline then separate live branch | Remove only owned block; future apply refused until admin re-enable |
| Replay at historical time | Offline | Historical artifact result only; no mutation or fresh permission |
| IPv4 baseline / target denied / control succeeds / restore | Single later live test | All timed independent connection evidence required, not exit status |
| Existing connection / IPv6 | Later fixture checks | Existing flow retained; IPv6 not claimed and no target IPv6 listener |
| Backend reachability / malformed input | Offline traps | No shell/network/privileged API reachable from simulation or replay |

The smallest first live test uses expiry restoration. Rollback/disable branches
require their own explicitly approved finite test plan; do not silently add repeated
live actions to exercise the full matrix. Keep all prior simulation regression
guarantees; test missing-crypto behavior using controlled imports only.

## Tentative implementation scope and gates

Likely later changes: `src/evidence_first_soc/policy/response.py` (versioned exact lab
proposal tied to operator scenario), `policy/authorization.py` (versioned request/
signature pairing binding proposal, enrollment and executor policy), existing CLI
registration and policy CLI dispatch for unprivileged preparation/show/replay,
`tests/integration/test_authorization.py`, `test_response_policy.py` and new focused
lab-action contract tests. Existing `policy/executor.py` simulation models remain
closed; extract/reuse shared immutable validation utilities only if necessary,
with compatibility tests. Versioned schemas and one development scenario/policy
example would accompany that later code, not be created now. Exact new module/file
names and helper packaging remain subject to implementation review. Do not add a
blanket `soc executor execute` or general action dispatcher.

Separate administrator-controlled helper artifact: one fixed action adapter,
service-config loader/enrollment resolver, bounded one-use journal/lock/reconciler
and remove-only recovery. Its source may be reviewed here, but privileged installation
must be outside user-writable code/venv; deployment paths and audited kernel interface
library/build are unresolved. Reuse artifact format conventions rather than another
case store or policy engine. The helper must independently revalidate copied artifacts;
unprivileged client cached verification is not sufficient.

Unresolved prerequisites: verify Ubuntu boot and kernel/nft timeout support; review
loopback hook semantics and namespace-only privilege confinement; choose independently
controlled helper/verifier packaging; specify crash-durable filesystem/journal behavior;
review current policy revocation/version authority; enroll target and fixture under
administrative control; provision a real operator signing identity outside test keys;
review action-specific effect evidence and restoration deadlines. No guest facts or
capability availability are inferred from earlier openat collection.

Separate authorization is required for implementation/schema changes, privileged
helper/enrollment provisioning, operator key/trust-policy setup, guest access and
namespace/server/firewall setup, and the exact finite live apply/observe/restore test.
A signed action approval is also required at runtime; design approval alone is not
that signature. No automatic progression to any of these steps.
