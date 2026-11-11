# Protected LAB TCP helper: build-only deployment contract

This is an **OFFLINE_ONLY**, unsigned staged payload, not an installable qualified
privileged runtime. No interpreter, stdlib, libnftables, enrolled namespace, policy,
trusted key, signing material, approval, journal or service is provisioned. The
detached integrity manifest identifies every payload file and directory, including
this document. Its independently recorded SHA-256 is the build artifact identity.
Detached metadata avoids self-hash recursion; hashing is not provenance authentication
or proof of runtime ownership. Verify both identity and protected filesystem layout.

## Contents and entry point

`lab_tcp_helper.py` is a fixed bootstrap calling the already verified helper's
`main`; `python/evidence_first_soc/` contains its exact 33-module static import
closure (including lazy evidence replay), not the general application CLI.
`schemas/` contains the 14 reviewed action, authorization and response schemas, plus four generated
command/helper receipt/supervision/disable-ack schemas pinned to the exact models.
`dependencies/` contains the mandatory installed Python distribution closure,
with RECORD-verified source identities and pinned versions. It excludes tests,
caches, executable installer scripts, editable metadata, .pth files and optional
extras. Metadata/licenses are retained. `compatibility.json` specifies versions,
ABI, fixed action and unavailable runtime requirements. No plugins are discovered
or called by the entry point; no provider SDK or network service is exposed.

The future invocation is fixed, with no environment or caller-selected executable:

```
/usr/libexec/evidence-first-soc-lab-tcp/runtime/bin/python3 -I -S -B /usr/libexec/evidence-first-soc-lab-tcp/lab_tcp_helper.py
```

Only one bounded command object on stdin and the existing structured supervision
receipt on stdout are supported. The existing internal `--worker` invocation is
reserved to the owned child process. All other argv options are rejected. No
configuration path, key, namespace, backend, rules, command or Python path may come
from a caller. Bootstrap failures return `lab-tcp-package-refusal/1`, exit 2,
system_change=false and retry_application=false; this is not a lifecycle receipt.
Intake/supervision/lifecycle receipts retain their original schemas and semantics.
The bootstrap delegates protocol parsing, authorization, lifecycle, supervision and
bounded I/O to the existing implementation. It supplies no alternate engine.

`-I -S -B` disables environment path injection, user/site processing and bytecode.
Application/dependencies resolve only from fixed payload-relative directories;
the isolated interpreter's stdlib remains necessary for offline testing. A future
protected runtime must place the entire interpreter/stdlib/native closure under
the prefix, because the original deployment gate rejects outside modules. Root
bootstrap requires the exact prefix and interpreter and checks root ownership,
symlinks and non-writability before importing application dependencies. A qualified
release must independently hash the bootstrap and full closure before invocation.

## Fixed protected layout (future provisioning only)

All ancestors must be root-owned, non-symlink and not group/other writable.
No executable code or native library may load from user-writable paths, the project
checkout, virtualenv, user-site, .pth file, editable installation or plugin registry.
The service administrator alone provisions and updates trust/configuration. Public
keys are data, not permission to rewrite policy. Private signing keys stay outside
this helper and are never installed here.

| Location | Owner/group | Permissions and writes |
| --- | --- | --- |
| `/usr/libexec/evidence-first-soc-lab-tcp` and code/dependency/schema directories | root/root | 0755 directories; 0644 data/source/native objects; interpreter executable 0755; no runtime code writes |
| prefix `runtime/` | root/root | separately qualified CPython, complete stdlib/extensions/ELF dependencies; no writable import directories |
| prefix `lib/libnftables.so.1` and required native closure | root/root | 0644 regular hash-pinned files; no symlink substitution or loader fallback |
| `/etc/evidence-first-soc-lab-tcp` | root/root | 0755 directory, administrator-only changes |
| `configuration.json` | root/root | 0640; exact typed Configuration with independent active trust/executor/scenario policy and public approvers |
| `enrollment.json` | root/root | 0640; independent typed Enrollment matching configuration exactly |
| `release.json` | root/root | 0640; original closed release/1 schema, exact full prefix hashes, native_version=1.1.3, json_schema=1; qualification cannot be claimed from this build |
| `/run/evidence-first-soc-lab-tcp` and `namespace` | root/root | 0755 directory; retained nsfs reference protected from substitution; creation/mounting separately approved |
| `/var/lib/evidence-first-soc-lab-tcp/journal` | root/root | 0700; preinitialized lock and journal.sqlite 0600; helper-only reservation, metadata, immutable receipt rows and SQLite transient journal writes |
| `/var/lib/evidence-first-soc-lab-tcp/evidence` | root/root | 0700 directories, immutable replay inputs 0600/0400; administrator-reviewed bounded data ingestion, helper reads only |
| optional `/var/log/evidence-first-soc-lab-tcp` | root/root | 0700 directory, 0600 logs; bounded receipts/diagnostics captured by a separately reviewed launcher; helper adds no arbitrary log path |

Emergency-disable state is the existing persistent SQLite metadata latch, not a
new caller-editable file. It commits before remove-only reconciliation and survives
restart. No automatic re-enable endpoint exists. Loss/corruption of state inhibits
new application; do not create a fresh ledger to reuse consumed approvals. History
must be retained; the existing 1024 operations/8192 receipts budgets do not permit
automatic pruning. Write paths are limited to this preprovisioned journal and
separately controlled receipt/log sinks, never package/configuration files.

Enrollment requires separately observed boot UUID, target namespace instance UUID,
nsfs device/inode and pinned handle, management namespace exclusion, the exact
exclusive IPv4 table/chain/set template, loopback only and no routes. For apply,
both IPv4 listeners must be present and no IPv6 target listener. Administrative
namespace/table/listener preparation is not request processing and is not packaged.

## Compatibility and native qualification

The selected native contract remains **libnftables 1.1.3**, SONAME
`libnftables.so.1`, JSON schema **1**, Linux x86-64. SONAME is not version proof.
The exact current ctypes API/argtypes/restypes are in the hash-pinned adapter:
`nft_ctx_new/free`, input/output flags, include-path/variable clearing, buffered
output/errors, buffer getters, and `nft_run_cmd_from_buffer`. Flags are NO_DNS|JSON
input and JSON|NUMERIC_ALL output. The synchronous command has no cancellable
deadline API; nonzero status after entry remains uncertain. Bounded native buffers
are 65536 output/4096 diagnostic bytes. No context is constructed by this build.

Only internally generated list-table, exclusive create-element, delete-owned-element
JSON is allowed. Fixed target: IPv4 TCP 127.0.0.1:18080; control: 127.0.0.1:18081;
timeout input is **10 seconds**, not milliseconds. Readback expiry is coarse integer
seconds under 1.1.3. Layout is ip/efs_lab_tcp_v1/output/blocked_endpoint, initial
SYN without ACK, accept chain policy and fixed drop. Never substitute 1.1.7 or a
broad/equivalent-looking rule to pass. Arch's 1.1.7 compile history and current
offline tests do not qualify 1.1.3 semantics or the guest kernel.

The payload's bundled Python dependency versions and hashes are exact; native Python
extensions are CPython 3.14 ABI/x86-64 from the current Arch development environment.
This payload is not compatible by assertion with a guest's interpreter, glibc,
libstdc++, OpenSSL/ffi/SQLite or kernel. The exact DT_NEEDED closure for the selected
1.1.3 library, its dependencies, runtime interpreter and extensions must be inventoried,
versioned, hash-pinned, protected and independently qualified on the guest. No such
closure is supplied. Current host ELF metadata may be inspected without loading it
and is evidence only. Python project ranges are not native ABI guarantees. Alternative
guest wheels/interpreter require a separately reviewed reproducible dependency build;
do not silently refresh this lock or application identities.

## Trust and bounded execution assumptions

Only LAB_DENY_NEW_TCP_ENDPOINT_V1 and AUTHORIZE_ONE_LAB_TCP_DENIAL_V1 are accepted.
The operator must independently review/sign the exact request, proposal, protected
trust/executor policy hashes, enrollment and deadlines with a separate signing tool.
Caller claims, review/simulation approvals, old signatures, historical replay and
foreign public keys confer no enforcement permission. Active protected configuration
and current authorization are revalidated by the existing Engine and CurrentPermission.
No real approval/key is created for this build; offline fixtures are TEST-ONLY.

Original five-second helper budget, owned-session/group cleanup, child resource limits,
one-shot namespace entry, single retained handle, ten-second kernel timeout and
fifteen-second cleanup margin remain. Controllable waits are bounded; arbitrary
syscalls may stall, signal requests do not prove group absence, suspension and host
failure can defeat timing/availability assumptions. Unknown application stays consumed
and must not be automatically retried/reinserted. Structured receipts separate fake
application, native acknowledgement, uncertain application and NOT_TESTED packet
effects. A receipt is not independent evidence of denial or restoration.

## Safe removal and emergency disable (later approval required)

Stop approving new applies. Request the existing DISABLE verb through the protected
entry point; verify the durable latch and preserve receipts. It reconciles/removes only
the recorded owned tuple, never inserts/refreshes. Unconfirmed namespace/layout/owner
means UNKNOWN and administrator escalation, not guessed deletion. INSPECT is read-only;
REMOVE uses the consumed use_key and remains remove-only after authorization expiry.
Do not flush a ruleset or reset the ledger. Before removing a future installation,
independently confirm owned element absence or timeout and restore target/control
observations; preserve consumed journal/audit history. Exclusive table/namespace
teardown needs its own identity-checked administrative authorization. No removal or
disable operation against a real system is performed here.

## Finite proposed guest preflight — separate approval required

1. Read-only guest identity inventory: CPU/OS/kernel/boot, interpreter/ABI/stdlib,
   filesystem durability, libnftables **1.1.3** package/source identity and complete
   ELF dependency/version/hash closure. Stop on any mismatch; no install/update.
2. Independently verify the reviewed payload/dependency/release identities, ownership,
   protected ancestors, import/search paths and absent writable/plugin/editable paths.
   This artifact remains unqualified; provisioning needs separate approval.
3. Review administrative public-key/policy provisioning and independent enrollment;
   confirm no real signing material is held by the helper and no approval is inferred.
4. In a separately approved disposable guest fixture, inspect the already prepared
   pinned namespace/boot, management exclusion, loopback/routes, exact nft template,
   empty owned set and both test-owned listeners. Provision nothing during preflight.
5. With fake native boundaries, repeat receipt/lifecycle/offline tests using the actual
   guest interpreter/dependencies; confirm strict no-effects and zero skips.
6. Independent reviewers decide whether to approve a finite native API/readback/kernel
   timeout qualification and then a separate single signed apply/effect/restoration
   experiment. Record actual new-target denial, unaffected control/existing connection,
   expiry/restoration and cleanup independently of helper receipts. None has occurred.

Stop after these bounded gates. This document authorizes no guest access, provisioning,
native context, namespace entry, listener, probe, live approval or enforcement.
