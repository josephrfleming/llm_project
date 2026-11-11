# Offline implementation: one lab TCP action

Design basis: [lab_tcp_enforcement_design.md](lab_tcp_enforcement_design.md), SHA-256
`7d5b548b4891fceaba6717ea550242058cff94d759a04c3151bcd9ccb84a5b71`.
The design document is unchanged. This is local source and offline testing only.
No deployment, guest operation, nftables command or network probe occurred.

## Implemented contract and API

`src/evidence_first_soc/policy/lab_tcp.py` implements a versioned exact proposal,
request, signed envelope, current/historical verification, protected configuration
input, enrollment validation and typed element requests. Existing response evidence
replay, canonical JSON/identity/hash utilities, TrustedApprover, aware clocks and the
same audited Ed25519 primitive are reused. The new signing domain is
`evidence-first-soc/lab-tcp-enforcement-authorization/1` followed by NUL and canonical
Signed JSON plus newline. The application accepts no private key and provides no
signer. Tests generate private keys only in RAM.

`create_proposal(response_id, configuration, store)` replays the original accepted
response and creates a NEW PROPOSE_ACTION object for the explicitly configured
`development.namespace-tcp-denial.v1` scenario. It preserves source boot/session,
Candidate/Case, routing, claim and response-policy references separately from the
new target guest boot/namespace. The association is development intent, not a threat
finding. Existing REQUIRE_REVIEW/simulation artifacts are unchanged.

`create_request`, `signing_bytes`, `envelope`, `verify`, `save_envelope`, `load_envelope`
and `replay` provide bounded artifact intake/export and deterministic identities.
The exact signed request binds proposal, target/enrollment, executor and trust
policy identities, lifetime, latest start, cleanup ceiling and nonce. The policy
representation is canonical validated typed data: those canonical bytes are the
snapshots whose hashes must match, not caller-selected trust roots.

`src/evidence_first_soc/policy/lab_tcp_lifecycle.py` provides Journal.initialize
(explicit fixture/admin operation only), Engine.apply, recover(remove=False/True),
emergency_disable, explain and replay_receipt. New versioned schemas describe the
closed contract. No CLI registration, execute command, helper installation or
privileged entry point was added. No generic backend/plugin loader was added.

Review/simulation grants cannot parse as lab grants. The explicit legacy diagnostic
verifies the existing signature at the CURRENT clock and returns SCOPE_INSUFFICIENT
for an otherwise AUTHORIZED legacy grant; it cannot apply anything. New APPROVE,
DENY, EXPIRED, INVALID and FEATURE_UNAVAILABLE remain explicit. Neither verification
nor receipts permit Boolean conversion into permission.

## Trusted configuration and namespace binding

Configuration is supplied by a host-side provider, not an envelope path or public
--policy option. It contains the one enrollment, active executor/trust policy and
operator scenario. The lifecycle re-fetches it and independently reconstructs the
proposal and verifies the signature before application. Request fields cannot
replace it. A separately deployed helper must load this provider from protected
service-owned configuration, never user-writable project paths.

Enrollment binds namespace instance UUID, boot UUID and nsfs device/inode; it excludes
the management namespace. The injected backend must resolve the enrollment to a
retained namespace reference and yield a session on that SAME reference. Before
any inspection, insertion or removal, the lifecycle checks successful entry and exact
entered identity. State must agree with enrollment/template, be loopback-only and
route-free; application also requires both listeners and no IPv6 target listener.
There is no current-namespace fallback. Recovery rejects replaced enrollment,
namespace or management substitution; a boot change closes old state without
operating on the new namespace. These checks are exercised with fakes, not observed
kernel objects. Real nsfs resolution, capability confinement and entry remain gates.

ElementRequest is a structured netlink intent, NOT shell/nft text. INSERT_ONCE binds
only the enrolled namespace and owned tuple 127.0.0.1:18080, IPv4/TCP, native timeout
10 seconds. It carries signed absolute latest-start/end bounds for the future
adapter to check; those fields are not kernel enforcement of UTC deadlines.
REMOVE_ONLY has no timeout or enforcement-expiry gate and cannot create a block. Template binds
`ip efs_lab_tcp_v1`, output chain, timed `blocked_endpoint` set, accept default and
initial SYN-without-ACK drop only. Existing flows/control port 18081 do not match;
IPv6 coverage is not claimed. It cannot flush a ruleset or select arbitrary objects.

## Persistence, races and uncertainty

The design left crash-durable storage unspecified. This implementation chooses a
bounded SQLite reservation/receipt journal, not another application case store:
rollback journaling, synchronous=EXTRA (including directory-sync behavior of that
SQLite mode), durable metadata hashes and immutable receipt rows. A service-owned
flock covers reservation commit, potential insertion and outcome commit. Initialize
is explicit; opening missing/corrupt state never creates a replacement ledger.
Limits: 1024 consumed operations and 8192 historical receipt rows; no pruning or
approval reuse. Actual filesystem/fsync guarantees still need deployment review.

An INTENT/RESERVED receipt commits before potential insertion, with original time
bounds, exact envelope and public configuration snapshot. A second immutable
reservation transition saves final bounds. Current policy, signature, time and
pinned target are checked again before insertion. Identical redelivery returns the
stored receipt without backend invocation or deadline refresh. Different concurrent
requests serialize; the loser receives CONFLICT. A different signature cannot reuse
a consumed request episode even after restoration: a fresh request nonce/identity
is required. This conservatively enforces the design's fresh-request requirement. Uncertain reservations are consumed.
No automatic reinsertion or promise of universal exactly-once execution exists.

Lost acknowledgement or interruption after INTENT yields UNKNOWN/RESERVED rather
than presumed failure. Explicit reconciliation finds matching active state without
refresh, absent state with uncertain past application, unexpected ownership with
UNKNOWN_CONFLICT, or unavailable/replaced target with UNKNOWN. No receipt does not
mean no effect. A pre-reservation crash may retry only because no effect was possible.

Removal uses protected enrollment and exact recorded owner, independent of approval
expiry. Absence means NO_ACTIVE_BLOCK, not proof of past success or connection
restoration. Emergency disable commits a persistent latch under the same lock before
remove-only recovery; no automatic re-enable API exists. It serializes with an
in-flight apply rather than interrupting that operation. If apply owns the lock first,
it may complete before disable removes the owned effect. The native timeout must
bound this interval in a real deployment. A blocked/hung helper, lost journal or
unavailable storage can delay/prevent latch persistence: report UNKNOWN and require
administrator recovery, never pretend disabling succeeded.

## Timing and receipt limits

Fixed timeout is 10 seconds from kernel insertion; no packet, retry or restart
refresh. Approval lifetime is at most 120 seconds; latest start is within 60 seconds
of issuance and strictly before approval expiry minus 15 seconds. Requested cleanup
ceiling must be covered by the signed approval (this contract requires that coverage;
it does not silently shorten the request when an operator signs a shorter expiry).
Final checks reject insufficient remaining time, invalid clocks and detected
UTC/monotonic discontinuity. No protection against privileged clock compromise.

Insertion time lies between final preflight and acknowledgement/readback. Journal
cleanup bounds conservatively start before possible insertion; no receipt claims
hard real-time commit from user-space timestamps. Late/uncertain completion is
UNKNOWN; a timed element already inserted is never reinserted. Kernel timeout,
suspend behavior, netlink commit/ack semantics and cleanup budgets remain unverified.
Future adapter/deployment review must qualify the 15-second cleanup budget under
these uncertainties before a live approval, not assume Python timestamps guarantee it.

Offline receipts say backend=TEST_DOUBLE, actual_kernel_application=UNVERIFIED,
intended_denial_observed=NOT_TESTED, connection_restoration=NOT_TESTED,
enforcement_state=NOT_EXECUTED and system_change=false. APPLIED/RESTORED in these
receipts describe fake-backend state/readback only. Reservations and transitions are
persisted in the protected journal; early refusal/unavailable-journal receipts are
returned for the caller to preserve. Refusal does not create a reservation. Receipt
replay validates immutable journal bytes/input identity and reconstructs signed
historical bindings, never reaches the backend or creates current permission.

## Deployment deliberately unavailable

Engine rejects any backend mode other than TEST_DOUBLE. This is a development API,
not a privileged sandbox: trusted Python callers can inject code, so it must never
be exposed directly as a root helper. No actual OS/netlink adapter source is present;
only action-specific structured request construction and the pinned-session interface
are implemented. No request Boolean can enable an absent backend.

The design's unresolved bootstrap/capability drop, helper packaging and audited
netlink library cannot responsibly be chosen by turning this working tree into a
root program. The smallest remaining decision is to select/review that narrow adapter
and a controlled helper build whose code, dependencies, trusted configuration and
journal path are not writable by clients. Existing project modules import wider
application dependencies for evidence replay; this is not a minimal privileged
release closure. That separation remains an explicit deployment prerequisite.
Preserving the existing authorization/response/executor modules byte-for-byte avoids
changing their implementation-hash replay semantics in this task.

Tests run only with NORMAL .venv and synthetic fixtures. Test traps reject subprocess,
setns/unshare, socket connections, signaling, privilege/account switches, sudo via
subprocess, general DisabledExecutor and move interfaces. SQLite/temp-file persistence
is permitted. Concurrent tests use threads and real file locking; fake clocks model
expiry without sleep. They do not verify real nftables syntax/kernel behavior or
namespace isolation. Exact commands/results/logs and retained temporary journals are
in `build/dev-lab-tcp-offline-001/`.

Next separately approved work: controlled adapter/build review and implementation;
protected guest helper/trust-key/enrollment/journal provisioning; guest namespace and
harmless listener setup; then one exact signed live apply/observe/expiry-restoration
test. Independent successful baseline, blocked NEW IPv4 target connections, reachable
control and restored target/control greetings remain mandatory. Privileged provisioning,
SSH/guest operations, firewall changes, probes and live approval are not authorized
by these offline tests. Stop before all of them.

## Subsequent adapter-source milestone

The initial closeout above describes the TEST_DOUBLE-only lifecycle milestone.
Concrete OS-facing source has subsequently been added in
`policy/lab_tcp_nftables.py`; see [lab_tcp_nftables_adapter.md](lab_tcp_nftables_adapter.md)
for the libnftables 1.1.3 interface, namespace binding, offline tests and deployment
gates. The lifecycle, original design and historical receipts remain unchanged.
Real adapter source exists but is NOT DEPLOYED and NOT EXECUTED. Engine still rejects
real backend mode; helper integration, accurate real-action receipts, supervision,
protected packaging, native qualification and every live effect remain separate work.
