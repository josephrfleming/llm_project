# Phase 13A — Linux endpoint outcome evidence V1

**OFFLINE_ENDPOINT_IMPLEMENTATION = PASS_WITH_EXPLICIT_LIMITATIONS.**
Actual versioned adapter, identity, process view, claim validator and synthetic
endpoint–Zeek proposal code are implemented. No collector was installed or run.

Baseline: `8aeef77966a7b6a45729224fd02a1f6762d3d7d9`, clean tree on
`phase12e/four-family-controlled-validation`. Successor branch:
`phase13a/endpoint-outcome-evidence`. The final commit is identified by Git history.

## Implementation and source pin

- [Adapter and identities](../../../src/evidence_first_soc/endpoint_v1/adapter.py)
- [SQLite process view](../../../src/evidence_first_soc/endpoint_v1/views.py)
- [Outcome claim validation](../../../src/evidence_first_soc/endpoint_v1/claims.py)
- [Endpoint–Zeek proposals](../../../src/evidence_first_soc/endpoint_v1/link.py)
- [Offline demonstration](../../../src/evidence_first_soc/endpoint_v1/demo.py)
- [Independent synthetic tests](../../../tests/unit/test_endpoint_v1.py)

Tracee **v0.24.1**, immutable revision
`b40e7f3f89ade93b7f480b9007ab8aafeb978472`. Read the
[source contract](source_contract.md) for exact definitions, hook points, types,
identity/time meanings, source pin verification and sensitive-field limitations.
Upstream source/definition hashes are in [validation_results.json](validation_results.json).
No downloaded code was executed. Existing IR/provenance, raw locator, source-link,
connection-view, claim validation and bounded-executor interfaces were inspected.
The successor reuses Typed/Fact, canonical identities and the existing streamed
file/offset/hash provenance pattern, plus SQLite. Historical schemas, rules,
routing precedence, thresholds and the native Zeek executor are unchanged.

Selected events: `execve`, `sched_process_exec`, `sched_process_fork`,
`sched_process_exit`, `openat`, `read`, `write`, `connect`, `security_file_open`,
`security_socket_connect`, `socket_accept`. This is a narrow native JSON profile;
unknown events and collector findings remain separate unsupported observations.
No universal Tracee adapter or mixed-sensor detection engine is claimed.

## Requests, observations and outcomes

| Source evidence | Supported interpretation | Not established |
|---|---|---|
| execve, returnValue 0 | Request observed | Successful execution |
| execve, negative ordinary errno | Explicit failed exec syscall | Any later attempt's outcome |
| sched_process_exec | Kernel image execution observed | Application completion, download, authorization |
| sched_process_fork | Task creation; process vs thread distinguished | Child application execution |
| sched_process_exit | Thread termination; group termination when explicitly reported | Overall application intent fulfilled |
| security_file_open / security_socket_connect | Request/security hook observed | Completion or authorization |
| openat nonnegative return | Returned descriptor | File content read or persistent content identity |
| read / write nonnegative return | Returned byte count at syscall layer | Durable/application-level success |
| connect return 0 | Connect syscall succeeded | Universal TCP handshake/application success |
| socket_accept | Local/remote socket observation | Accept syscall outcome; source emits constant zero |

EINPROGRESS/EALREADY and interrupted/restart statuses remain incomplete. Missing
arguments or return evidence cannot satisfy an outcome predicate. Conflicting
returned quantities and contradictory outcomes remain explicit. Defined claim
predicates require process and operation bindings, the appropriate event/stage,
and successful raw-byte replay; request-only completion claims are rejected.
No claim can turn Zeek files.log into endpoint file creation or a command line
into a completed download. Successful execution does not imply benignness.

## Identity and bounded process views

Source records are exact file occurrences: scope, file hash, line, byte offset,
length and record hash. Identical bytes at separate occurrences stay distinct.
Process references use scoped host PID plus source processEntityId, with explicit
32-bit hash-collision uncertainty. PID/name-only fallback is prohibited. Host,
namespace and thread IDs are separate; contradictory leader start times disable
outcome claims for that reference. Parent identity can remain unavailable.
Exec image observations have separate occurrence-bound revision references and
do not automatically create processes. Fork child lifetime references are not
silently unified with the collector hash namespace.

File and socket references are occurrence-scoped. Paths, FDs and tuples do not
create persistent object identities. Descriptor reuse is not joined without
lifetime evidence; this adapter does not model close/dup/inheritance. Socket roles,
address family and IPv6 fields are retained. Transport is unavailable on selected
socket records. Optional network namespace is an explicit collection-scope
assertion, not a field invented in Tracee output.

Process views contain executable/identity facts, operations, outcomes, file/socket
references, bounded reported parent/child context, uncertainty and raw locators.
Only `TRACEE_REPORTED_PARENT` is permitted for context expansion. Incident membership
is empty, and both successor and historical case gateways reject this relation
as a case-merging input. No arbitrary provenance/entity-edge traversal occurs.

Bounds are enforced: input records at most 1 MiB, normalized indexed records at
most 4 MiB, batch bytes at most 8 MiB, batches at most 1,000 records, total ingestion
at most 100,000 records / 1,200 seconds. A byte budget may flush a batch early.
Views permit at most four ancestry and four descendant steps, 64 process references,
a one-hour interval and 100 observations/page, with a ten-second SQLite query
budget. Defaults are smaller. Snapshot/query-bound pagination returns counts and
continuation cursors; omitted time/missing-time observations include a bounded ID
prefix and reason. Deferred relatives expose reference prefixes, counts, reasons
and a retrieval direction. Unrecorded or missing process evidence stays missing.
Views are source context, not alerts, incidents or authorization decisions.

## Synthetic cross-sensor proposals

The paired synthetic fixtures exercise a `socket_accept` tuple against a Zeek conn
summary, with explicit endpoint/Zeek sensor and capture scopes, no-NAT placement,
network namespace, declared transport and clock-error budget. Both endpoints and
roles, protocol assumption and a compatible interval are required. Output states:
uniquely compatible under declared assumptions, ambiguous, insufficient linkage
evidence, or no compatible observed candidate. No exact shared source ID is claimed.
Missing tuple/namespace/clock evidence, excessive clock error, budget exhaustion,
and link-local IPv6 without interface binding are insufficient. Two compatible
processes remain ambiguous; later address reuse outside the interval is unmatched.
Incomplete candidates prevent a false unique result over the supplied population.

IPv4 and IPv6 unique fixtures pass; two-process ambiguity, namespace mismatch,
address reuse, missing tuple and clock uncertainty controls pass. No real paired
collection exists for this implementation. Phase12E receipts remain ground truth,
and no endpoint events are synthesized for its historical capture.

## Offline validation and demonstration

Final endpoint tests: **60 passed, 0 failed**. Relevant historical regressions:
**306 passed, 0 failed**, run in the earlier combined 358-test invocation with the
then-current 52 endpoint tests. The final endpoint-only rerun covers subsequent
endpoint changes. Thus 366 distinct final endpoint/historical tests are covered;
this is not a claim that 366 ran in one invocation or that the full project suite
ran. Warnings were existing PySigma/Pyparsing deprecations (343 in the combined run,
two in the final endpoint run). No historical campaign/analyzer was executed.

Tests declare expected outcomes independently in source. Fixtures are project-authored
synthetic JSONL created only under local temporary directories. Upstream examples
retain their attribution in the contract and are not labeled real project captures.
Every selected event shape passes raw trace-back; duplicate occurrences stay distinct,
modified raw bytes and forged derived outcomes are rejected. Claim tests cover
request-only rejection, wrong bindings, contradictory outcomes and identity collision.

The final local demonstration is in
`build/phase13a/endpoint-outcome-evidence-v1-complete/` (ignored). It verifies 23/23
raw records and matching semantic snapshots/process views across:

| Order / configured size | Records | Actual processed chunks |
|---|---:|---:|
| natural / 1 | 23 | 23 |
| natural / 4 | 23 | 6 |
| reverse / 7 | 23 | 4 |
| interleaved / 10 | 23 | 3 |

All configurations actually cross chunk boundaries. A separate byte-budget fixture
also verifies early batch flushing. Unique per-configuration stage keys preserve
each measurement. The saved total monotonic demo elapsed time includes initialization,
fixture writes, normalization, all configurations and raw verification, excluding
final summary serialization. OS process-lifetime high-water RSS is separate from
boundary VmRSS samples; samples can miss brief peaks. This tiny demonstration is
not a production scalability or memory-limit certification. Exact saved values
and provenance are in validation_results.json, not reconstructed from stage sums.

Reproduce offline tests:

```sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest tests/unit/test_endpoint_v1.py -q -p no:cacheprovider
```

For a separately requested synthetic demonstration, the module entry point is
`python -m evidence_first_soc.endpoint_v1.demo --output <new-local-directory>` with
`PYTHONPATH=src` and bytecode writing disabled. It refuses an existing directory.
It never installs, starts or contacts a collector.

## Host readiness and one manual prerequisite

[host_readiness.json](host_readiness.json) records fresh unprivileged inspection:
Linux `6.18.51-1-lts`, x86_64; readable BTF (6,293,508 bytes); selected BPF, kprobe,
tracepoint, perf and BTF kernel options enabled. Tracee, Docker and Podman were not
found in PATH. The inspection process has zero capabilities, NoNewPrivs=1 and
seccomp filtering; those are this process's restrictions, not a complete inventory
of all host privileges. Unprivileged BPF is disabled (2), perf_event_paranoid=2.
The auditd service query was unavailable; installed auditctl does not establish
current auditd state. No privileged retry was performed. Container detection says
container-other, but KVM/QEMU/virsh were not available and a suitable isolated lab
was not established. This kernel's live compatibility with the pin is untested.

**One next manual prerequisite:** make a disposable x86_64 Linux lab VM available
with BTF and human-administered BPF privileges for a separately reviewed pinned
Tracee installation. Nothing in this report authorizes instrumentation.

A possible later, separately authorized benign check is approximately **three
minutes**: one scoped lab process executing a benign helper and a nonexistent path,
using a temporary file, and making one loopback connection to an owned listener.
No check, listener, capture or privileged configuration was executed here. Exclude
environment variables, file contents and packet payloads; use only clean synthetic
arguments/paths and narrow event/process scope. This is not another campaign plan.

## Preservation and limits

All pre-existing tracked files and all Phase12E session build files have matching
before/after hashes (counts and runtime hashes in validation_results.json). Historical
rules, schemas, graph/case logic, reports, raw evidence and outputs remain unchanged.
No QUIC repair, routing tuning, new graph database, model or provider was added.
Raw fixtures/databases remain local and ignored, outside the four tracked reports.
No upload occurred. A tracked derivative does not back up ignored evidence.

Source claims assume kernel/collector integrity and adequate scope. They do not
prove collector completeness, maliciousness, authorization, benignness, real
cross-sensor attribution, production accuracy or detection efficacy. Attacker-
influenceability labels survive the derived view; strings are data, never trusted
instructions. The engineering session is model-assisted.

- OFFLINE_ENDPOINT_IMPLEMENTATION = PASS_WITH_EXPLICIT_LIMITATIONS
- LIVE_ENDPOINT_COLLECTION = NOT_TESTED
- REAL_CROSS_SENSOR_LINKAGE = NOT_TESTED
- DETECTION_EFFICACY = NOT_EVALUATED
- EXPERIMENTAL_MODEL_CALLS = 0
- NEW_CAPTURE_SESSIONS = 0
- ATTACK_EXECUTION = 0
- CONTAINMENT_ACTIONS = 0
