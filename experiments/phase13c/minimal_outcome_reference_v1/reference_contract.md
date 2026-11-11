# Openat reference and future source-check contract V1

The claim is exclusively: **this specified openat invocation returned a nonnegative
descriptor**. No subsequent read, application completion, durability, authorization
or persistent file identity follows. The frozen
[Phase 13B claim](../../phase13b/claim_evidence_protocol_v1/claim_contracts.json)
and [Tracee profile](../../phase13a/endpoint_outcome_evidence_v1/source_contract.md)
remain authoritative. No adaptive policy, general planner or other operation family
is implemented.

## Reference collection and normalization

The supported helper profile is Linux x86_64, single-threaded, unprivileged and
launched by the provided supervisor with a minimal environment and only two inherited
pipe FDs. No target path or setup condition appears in its command line. A random
128-bit run ID and ordinal 1 identify the measurement independently of outcome.
The evaluator-only control pipe carries present/absent preparation and a later
release byte. The helper creates its workspace; only the fixed relative name
`target` can be measured. The setup open uses distinct creating flags outside the
recorded interval. Loader opens use other paths. The measured call is one explicit
`SYS_openat`, with the retained directory FD, fixed read-only/no-follow/close-on-exec
flags and mode zero. The helper has no measured retry loop, including after EINTR.
Kernel-internal behavior is not independently observed by this helper.

The Linux manuals document descriptor returns for successful opens and libc
`syscall()` error translation to `-1` with errno. Mode has no creation effect under
the selected flags. See [open(2)](https://man7.org/linux/man-pages/man2/open.2.html)
and [syscall(2)](https://man7.org/linux/man-pages/man2/syscall.2.html).
For a complete receipt, preserve the userspace value exactly. On nonnegative return,
errno is null, because it is not applicable. On `-1`, preserve the immediately saved
positive errno. A **candidate** kernel numerical comparison is `return` for success
and `-errno` for failure, conditional on the documented libc interface, one syscall
and the verified source event. This does not itself validate the kernel observation.
Do not compare userspace `-1` directly with a Tracee `-ENOENT`. Interrupt/restart or
unexpected statuses retain the frozen source contract's insufficiency rules; the
future feasibility pair requires an ordinary explicit error, not a promoted status.

The receipt channel has three bounded JSONL frames: ready, result, cleanup. Ready
includes neutral run ID, ordinal, PID/TID, operation and numeric argument identity,
directory device/inode, private workspace locator and embedded helper-source hash.
The helper waits while the supervisor reads the live child's `/proc` start-time
ticks, namespace IDs, boot ID and tick frequency. These are reference-harness scope
reads, not Tracee/audit/eBPF collection. Tick precision and PID-namespace placement
are explicit; no source entity ID is fabricated.

Before the syscall the helper reads REALTIME, BOOTTIME, MONOTONIC in that order;
after saving return/errno it reads MONOTONIC, BOOTTIME, REALTIME. Thus each pre/post
pair brackets the call; they are not the exact kernel entry/exit instants. Negative,
reversed or over-ten-second brackets fail validation. The readings permit bounded
offset comparisons but do not establish the collector's clock offset/error bound.
Realtime jumps can invalidate matching even if local ordering passes.

The supervisor preserves exact received bytes and SHA-256, binary SHA-256, compiler
command/version, architecture/libc and source SHA-256. Its evaluator envelope has a
separate canonical-JSON hash excluding the hash itself and the trailing file newline.
These hashes provide integrity linkage, not authentication or infallibility. It
accepts exactly one result frame with count 1, verifies run/build/PID/argument/time
binding, and requires recorded FD/workspace cleanup. Output files are mode 0600
inside new mode-0700 directories. No receipt, expected condition or verdict is
obtained from a sensor, adapter, index or final claim evaluator.

Missing/truncated/malformed/repeated receipts, failed clocks, process failure or
logging loss remain explicit INCOMPLETE_OR_INVALID with reference UNKNOWN; retained
bytes may still document part of the attempt. A logging failure is never an openat
failure or proof of non-execution. The supervisor makes no retry. A timeout closes
control, waits briefly for cleanup, and may terminate its own stuck child; any
leftover workspace remains unverified and is not recursively removed. Supervisor
disk-write failure raises rather than fabricating a complete record. A crash can
prevent durable reference recording; neither channel claims crash-proof collection.

Safety assumes trusted invoking-user processes and the OS temporary-directory
service. `/tmp` may have a UID mapped by a sandbox; it must be a nonsymlink directory
with sticky protection if group/world writable. Every created workspace itself must
be owned by the invoking user with exact mode 0700. Target ownership, type, link
count and inode/device identity are checked before descriptor-relative cleanup.
The native helper never follows the measured target as a symlink. This is not
isolation from a malicious process with the same UID or a compromised kernel.

Reference strengths: direct actual return/errno, separate userspace collection
channel and immutable custody of the received bytes. Shared assumptions: kernel,
libc, compiler, clocks, process identity and workload setup. Independence from the
Tracee collection path does not mean an independent kernel, independent human
adjudication, or independence of model-assisted design. Source checks below are
still required.

## Future binding — outcome blind and NOT_TESTED

Pin: Tracee v0.24.1, commit
`b40e7f3f89ade93b7f480b9007ab8aafeb978472`. Reinspected official immutable sources:
[openat definition](https://github.com/aquasecurity/tracee/blob/b40e7f3f89ade93b7f480b9007ab8aafeb978472/pkg/events/core.go#L6973),
[sys_exit_submit](https://github.com/aquasecurity/tracee/blob/b40e7f3f89ade93b7f480b9007ab8aafeb978472/pkg/ebpf/c/tracee.bpf.c#L265),
and [event decoding](https://github.com/aquasecurity/tracee/blob/b40e7f3f89ade93b7f480b9007ab8aafeb978472/pkg/ebpf/events_pipeline.go#L201).
They define numeric `dirfd:int32`, `pathname:string`, `flags:int32`, `mode:uint16`;
save syscall arguments, report the exit return and restore entry time; convert boot
time and thread start time to epoch time. Retrieved hashes match the prior source
pin. The source's collision-possible 32-bit entity IDs remain qualified.

The future binder must receive only an allowlisted identity/argument/time projection
of reference metadata, never the actual return, errno, condition, receipt hash or
reference verdict. It must:

1. Establish the same guest host/boot, collector instance, sensor/capture scope and
   PID/mount namespace placement. Prefer helper and collector in the guest's same
   host PID namespace; otherwise verify an explicit mapping. Do not label the
   helper's namespace PID a Tracee host PID by assumption.
2. Anchor the supervised child lifetime with boot ID, PID/TID, `/proc` start ticks
   and the pre-call barrier. Verify sensor `threadStartTime` against the corresponding
   tick-quantized lifetime interval using a documented clock mapping and uncertainty.
   Source process/thread entity IDs come from disclosed sensor identity evidence;
   they cannot be reconstructed exactly from rounded `/proc` ticks. PID alone is
   insufficient; contradictory lifetimes or unresolved collisions block matching.
3. Bound the Tracee entry timestamp with the helper's BOOTTIME bracket transformed
   through the collector's verified boot-to-epoch mapping. Include the measured
   conversion/calibration error. Current helper REALTIME readings are corroboration,
   not proof of the collector's cached offset. Stop if mapping error is unknown,
   a clock step/suspend cannot be accounted for, or precision cannot separate candidates.
4. Filter `eventName=openat`, exact PID/thread/lifetime, retained dirfd, literal
   `target`, numeric fixed flags and mode zero. Setup opens have other flags; loader
   and logging operations are outside this exact selector. Verify native unparsed
   arguments and occurrence provenance; no coercion of the audited public sample's
   symbolic flags is authorized. The receipt's directory inode is custody context,
   not an invented Tracee openat field. A returned FD is not a stable identity.
5. Enumerate all candidates in the bounded scope without reading their outcomes for
   selection. Zero candidates means missing evidence; multiple indistinguishable
   invocations mean AMBIGUOUS. Duplicate physical occurrences remain recorded and
   require independently justified deduplication; never select the agreeing result
   or an arbitrary nearest timestamp. Only after unique binding is frozen may the
   evaluator read R and compare returns.

The helper is tested; **LIVE_BINDING=NOT_TESTED**. Exact event configuration,
collector clock conversion/calibration and lifetime association in an appropriate
guest are missing. No field in this task certifies them. If these cannot support
unique binding, stop with that specific gap instead of building a new tracing platform.

## Frozen minimal comparison proposal

One future isolated-lab session, at most **180 seconds**, two measured invocations:
one controlled target-present and one target-absent attempt, each a fresh helper
process/workspace with a neutral ID. This is a feasibility pair, not a statistical
dataset. Assignments, order and pair quotas stay evaluator-only; investigators do
not learn that one of each outcome is intended. Do not relaunch to fill a favorable
outcome quota. If receipts do not show one nonnegative return and one ordinary
explicit failure, report feasibility incomplete rather than inventing outcome counts.

Prerequisites are an appropriate isolated guest, the pinned collector with verified
event/numeric-output configuration and valid operation/clock bindings. Arch host
build success is not guest readiness. Proposed additional bounds: 10 MiB combined
new sensor/reference bytes, 100 MiB local expanded data, 1 MiB per source record,
two helper invocations, no retries or second capture session. Stop on scope drift,
unrelated sensitive capture, instrumentation failure, missing reference or budget
exhaustion. Restrict permissible evidence to relevant openat and required identity
context; exclude environment, content/payload, setup conditions and receipt-pipe
contents. No VM/collector setup or privileged command recipe is supplied. This
proposal does not authorize collection.

Keep five objects distinct: R (what the helper observed), captured immutable source
bytes C, permitted subset U, each condition's actual disclosure D, and the conclusion
justified by D. R may be known when C is absent; that does not make a source claim
supported. C may contain information forbidden to every condition. Record all
attempted invocations, missingness, source disagreement and ambiguous bindings.

| Condition | Disclosure | Competent conclusion rule |
|---|---|---|
| Raw outcome | Complete selected raw occurrences and necessary disclosed identity/conflict closure, exact indexed lookup | Read actual typed arguments and return under the same source contract; success/error/gap/conflict rules apply |
| Outcome-aware typed | Transformation of the identical selected occurrences, with legitimate access to the same raw provenance and closure | Preserve the raw conclusion; agreement is expected and legitimate, not superiority |
| Request-only derivative | Same permitted binding/context projection, with outcome/stage-completion/result quantities explicitly withheld | Usually INSUFFICIENT for this outcome claim; never assume success or infer failure from omission |

Raw and typed share claim meaning, reference standard and legitimate evidence
universe. They may use different parsers; neither gets R. The final evaluator
separately audits D-relative justification and R-relative agreement. Ordinary bound
terminal error can refute; missing return, unavailable source, malformed required
fields, ambiguous lifetime/invocation or incomplete status cannot. Contradictory
same-invocation outcomes yield INSUFFICIENT with conflict and both locators, even
when one agrees with R. Missing source data never proves syscall failure.

Preserve authoritative bytes with the existing file/record hash, line/offset/length
storage and replay machinery. Reuse the existing process/time and operation indexes
for competent selection; do not introduce a planner. The existing global
`ProcessIndex.view` conflict/identity summaries and `validate_claim` scans must not
be used over undisclosed U to answer a condition. Use only that condition's disclosed
records and paid scope closure. No hidden existence flags or favorable-record index.

The request-only derivative has its own hash and a custodian manifest linking it
to exact original locators and the versioned field-removal rule. That manifest and
original outcome-bearing hashes/paths cannot grant the request-only condition access
to withheld fields. Provide neutral derivative locators. Removing returnValue while
leaving derived outcome, result quantity, success stage or error text would leak the
answer and invalidate the comparison. A derivative is not edited authoritative data
and does not simulate actual collector loss.

Count initial disclosures, all pages, metadata, repeats and provenance verification;
report backend indexing/hash work separately if efficiency is discussed. With only
two invocations, report individual bindings/verdicts and gaps, not superiority or
statistical efficacy. Request-only coverage loss is an information-availability
effect. Neither matching typed/raw results nor that loss establishes graph, AI or
adaptive-retrieval benefit. No condition was evaluated in this task.
