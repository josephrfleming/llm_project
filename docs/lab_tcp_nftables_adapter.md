# Undeployed libnftables adapter for the one lab action

Design basis: [lab_tcp_enforcement_design.md](lab_tcp_enforcement_design.md), unchanged
SHA-256 `7d5b548b4891fceaba6717ea550242058cff94d759a04c3151bcd9ccb84a5b71`.
This milestone adds OS-facing SOURCE, not a deployment or kernel experiment.

## Concrete call path and API basis

`policy/lab_tcp_nftables.py` implements `LibnftablesBackend.pinned_session` →
`Session.inspect/insert/remove` → internally generated JSON → `CtypesLibrary.run`
→ official `nft_ctx_new` / `nft_run_cmd_from_buffer` / buffered result functions /
`nft_ctx_free`. It also implements actual Linux namespace resolution, nsfs type
validation, `os.setns` and procfs identity/state checks. Tests replace these external
boundaries; none of those native effects was executed.

The selected contract is upstream nftables/libnftables **1.1.3**, JSON schema 1.
Primary upstream-authored sources are available in Debian's versioned source mirror:

- [JSON API manual](https://sources.debian.org/data/main/n/nftables/1.1.3-1/doc/libnftables-json.adoc): structured list/create/delete, concat tuples, formal timed elements.
- [C API manual](https://sources.debian.org/src/nftables/1.1.3-1/doc/libnftables.3/): contexts, flags, buffered output/errors and command return status.
- [JSON parser](https://sources.debian.org/src/nftables/1.1.3-1/src/parser_json.c), `json_parse_set_elem_expr`: input seconds multiplied by 1000 internally.
- [JSON serializer](https://sources.debian.org/src/nftables/1.1.3-1/src/json.c), `set_elem_expr_json`: remaining milliseconds divided by 1000, truncating to integer seconds.
- [C implementation](https://sources.debian.org/src/nftables/1.1.3-1/src/libnftables.c), `nft_run_cmd_from_buffer`: synchronous parse/evaluate/kernel path, nonzero return can arise at different stages; no operation deadline argument.
- [Linux man-pages: setns](https://man7.org/linux/man-pages/man2/setns.2.html) and [nsfs ioctl](https://man7.org/linux/man-pages/man2/ioctl_nsfs.2.html): namespace descriptor/type/entry semantics.

Direct upstream git hosting was not accessible during inspection; the versioned
mirror above contains upstream source, not an independent security audit. Runtime
metadata must identify exactly 1.1.3; other versions require a reviewed qualification
change rather than silent compatibility. Arch's installed package is 1:1.1.7-3,
not the selected runtime release. Its headers/library permitted an ABI compile/link
check only. No native library was loaded and no context was initialized. The
optional Python nftables binding is absent and unnecessary: this source uses stdlib
ctypes. Future packaging must pin/review the actual native library and dependency
closure; SONAME alone is not a version or integrity proof.

## Supported requests and exact scope

Only these internally constructed requests can leave the Session:

| Intent | JSON operation | Effect |
|---|---|---|
| Inspect | list table `ip efs_lab_tcp_v1` | Read enrolled layout and element state |
| INSERT_ONCE | create element in `blocked_endpoint` | Exclusive tuple insertion, owner comment, timeout **10 seconds** |
| REMOVE_ONLY | delete element with exact tuple | Remove that owned tuple only, never insert/refresh |

Tuple is always IPv4 127.0.0.1:18080. JSON timeout is **10**, not 10000; 10000 is
libnftables' internal millisecond representation. Returned expiry is coarse integer
seconds, not a precise deadline. Unknown operation/request fields are rejected;
caller JSON, rule text, paths or evidence strings are never forwarded. Owner comment
is only the validated deterministic single-use identity.

Runtime does not provision or repair anything. Readback must contain exactly the
owned table, one accept-policy output filter chain at priority 0, one timeout-enabled
IPv4-address/TCP-port concat set, and the fixed rule. The rule requires TCP and
`flags & (SYN|ACK) == SYN`, then tuple membership, then a fixed counter and drop. It excludes ACK-bearing
established connections, control port 18081, IPv6 and other endpoints. No packet
path set update, replace, upsert, include file, shell or arbitrary executable exists.
The structural readback contract accepts numeric output for these fixed expressions;
native output normalization still requires guest qualification. Unknown equivalent
forms also fail closed. No fallback broadens the rule.

The design's supporting rule counter is read-only metadata in
`Session.last_rule_counter`. Only nonnegative 64-bit integer packet/byte values are
accepted; values are normalized solely for structural template comparison. Changing
counts cannot change a match, refresh an element or confer authority. No counter
delta substitutes for independent connection observations.

Only an empty set permits insertion. `create` supplies exclusive semantics even if
an element appears between query and mutation. A pre-query conflict rejects before
mutation; a nonzero mutation result is conservatively uncertain, not retried. Removal
first validates the layout, pinned namespace and exact recorded owner. Absence causes
no deletion call; foreign ownership causes refusal. Only the fixed tuple is deleted.
A trusted administrator bypassing the helper lock can race ownership inspection:
this source does not protect against malicious privileged actors.

## Namespace and authority ordering

Future protected enrollment is fixed at
`/etc/evidence-first-soc-lab-tcp/enrollment.json`; its pinned nsfs mount reference is
`/run/evidence-first-soc-lab-tcp/namespace`. These are packaging constants, not request
paths. Root ownership/non-writability/symlink checks cover ancestors and leaves.
Resolve that enrollment, compare boot UUID, nsfs device/inode and instance UUID,
verify `NS_GET_NSTYPE == CLONE_NEWNET`, reject the management/current namespace and
unexpected starting namespace. A single OS thread is required.

Keep the opened target FD for the entire session, call setns on that FD, then
confirm the thread's current namespace identity and boot. **Only then** construct
the library boundary; each context is constructed later still, within the entered
session. Entry failure never falls back. Contexts are freed before session exit/FD
closure. The worker stays in the target namespace until process exit; it does not
switch back to management or support a second namespace invocation in that process.
Closed sessions refuse further calls. Recovery follows exactly the same binding.

Procfs checks inspect interfaces, main IPv4 routes and TCP listener tables without
connection probes. Only `lo`, no main IPv4 routes, both exact IPv4 listeners and no
IPv6 target listener are required for apply. IPv6 cannot obtain external connectivity
through other interfaces in this fixture, but no IPv6 denial is claimed. Namespace
and kernel/administrator trust assumptions from the design remain unchanged.

The existing Engine independently verifies the envelope from its protected config
provider before entering a session, persists the consumed reservation, serializes
transitions, and revalidates before insert. `CurrentPermission` additionally reuses
`lab_tcp.verify`, exact request equality and the current protected configuration
**after the adapter query and immediately before the C command invocation**. It
checks current signature/policy/scope/expiry, remaining start/15-second cleanup budget
and UTC/monotonic continuity. There is no cached authorization Boolean. Review and
simulation signatures remain different contracts and insufficient scopes.

Configuration/provider injection is trusted helper composition, not authentication
of an application-selected policy. A future helper must independently load keys,
active policy/configuration, evidence inputs and enrollment from service-controlled
storage. It must never accept a public --policy path or caller 'verified' field as
its trust root. Signing remains separate; this work provisions no key or approval.

## Results, uncertainty and bounded-wait prerequisite

Closed adapter outcomes distinguish definitely rejected before application,
application acknowledged, application uncertain, owned effect observed, effect
absent at observation, and unsupported/incompatible backend. No outcome allows
Boolean conversion into permission. Numeric C return status is inspected; error
text is bounded diagnostic data, never the authority for a retry or success.

A zero mutation return acknowledges application, not packet denial or restoration.
Readback can independently observe the element; it still cannot establish connection
effect. Nonzero mutation return, malformed/oversized mutation output, exception or
lost acknowledgement is uncertain once the command was entered. Context/buffer setup
or final permission failure before command entry is definitely rejected. Query
failure cannot prove absence. No insertion is retried, including after reconciliation.

Copied output is limited to 64 KiB, diagnostics to 4 KiB, internal request to 4 KiB;
duplicate keys, malformed/deep JSON, extra objects and unknown layouts fail closed.
These limits do not bound libnftables' internal allocations or synchronous wait.
C buffers are copied only up to NUL/limit. A fresh C context per command avoids reuse
of cached layout observations, but it does not solve kernel/user-space TOCTOU.

**Required before deployment:** a narrow protected one-shot supervisor must bound
the worker's memory and the synchronous library operation/whole invocation. Select
and qualify fixed operation deadlines within the design's five-second uncertainty
margin, rather than claiming Python clock checks interrupt C calls. A supervisor
interruption after durable INTENT is UNKNOWN and consumed, never a retry; subsequent
one-shot reconciliation/removal uses the same journal and target lock. Watchdog
mechanism, capability confinement and crash-durable deployment filesystem are not
implemented here. No hard real-time or approval-expiry guarantee is asserted for
an unsupervised native call. Native timeout remains the only lifetime mechanism,
and actual guest timeout/suspend semantics are unverified.

## Reuse and deliberate deployment gates

No lifecycle, reservation, lock, disable or replay mechanism is duplicated. Tests
bridge the real adapter class to the existing TEST_DOUBLE-only Engine with a
**test-file-only subclass** and fake library/syscalls. All production paths retain
`REAL_LIBNFTABLES_UNDEPLOYED`; Engine refuses that mode. The module is not registered
or imported by ordinary CLI commands. Importing it alone performs no native operation.
No execute command, helper entry point, automatic backend selector, daemon or service
is added. An environment variable/request Boolean cannot pass the source-path gate.
Native construction also rejects this user-writable source-tree path even as root.

The proposed independently controlled release prefix is
`/usr/libexec/evidence-first-soc-lab-tcp/`, with fixed native library
`lib/libnftables.so.1`. This is a packaging contract, not an installation. Before a
helper can be enabled, separately review a minimal release dependency closure,
root-controlled interpreter/code/configuration/library hashes, sanitized loader/import
environment, namespace bootstrap and privilege drop, supervisor, journal permissions,
trusted intake, revocation authority, and the controlled Engine integration. Accurate
versioned real-action receipts are also required: the current Engine deliberately
emits TEST_DOUBLE/UNVERIFIED/NOT_EXECUTED/system_change=false and must never be used
unchanged to describe a real mutation. No deployed helper may run this repository
or its venv as root. Path checks are not a sandbox against arbitrary Python callers
or a substitute for release/dependency control.

The existing consumed ledger, concurrent/conflicting request handling, disable latch,
remove-only recovery, lost-ack/crash reconciliation and read-only replay are exercised
using the adapter's actual JSON/error logic with boundary fakes. Duplicate delivery
never calls create again or refreshes timeout; unknown episodes remain consumed.
Historical replay never constructs transport or establishes current permission.
Offline receipt APPLIED/RESTORED states still describe fakes only.

## Verification and next separate approvals

Audit logs, exact commands, hashes, JUnit cases and retained temporary journals:
`build/dev-lab-tcp-adapter-offline-001/`. Focused adapter + lifecycle + authorization
+ simulation/response/CLI regressions run in the ordinary project venv, no injected
system packages. Native ABI compile/link is not a native adapter integration test;
the compiled binary is explicitly not run. No libnftables context, setns, netlink,
nft command, networking probe, package installation or guest operation occurred.

Separate approval is required for protected-helper integration/receipt versioning,
packaging/supervision/capability review and provisioning; native dependency/trust-key/
enrollment/journal installation; guest namespace/table/rule/listener setup and kernel
qualification; and one exact signed live apply/observe/expiry-restoration test.
Baseline target/control greetings, denial of NEW IPv4 target connections, unaffected
control/existing connection and restored target/control must be independently observed.
No offline result verifies guest isolation, kernel timeout, packet effect, safety,
IDS accuracy or IPS effectiveness.

REAL_ADAPTER_SOURCE_IMPLEMENTED = yes
REAL_ADAPTER_DEPLOYED = false
REAL_ADAPTER_EXECUTED = false
KERNEL_EFFECT_VERIFIED = false
