# Tracee source contract — endpoint evidence V1

## Immutable pin and verification

Selected release: **v0.24.1**. Annotated tag object:
`042fd1b5496cf3aded353dbb9e4d959101321c04`.
Peeled commit: **`b40e7f3f89ade93b7f480b9007ab8aafeb978472`**.
Verified with public `git ls-remote` and the
[official release page](https://github.com/aquasecurity/tracee/releases/tag/v0.24.1),
then inspected the immutable commit archive. No downloaded collector code was
installed, built or executed. No local cryptographic tag-signature verification
was performed. No attached paper was available in this workspace; the source
contract is independently pinned to the release requested by the researcher.

Archive SHA-256: `84adc2579b529dc89ea2ee6936c67357fe2b08a19fa42868a167dc56b76a73a9`.
All inspected upstream file hashes are in `validation_results.json.upstream_pin`.
The adapter's 11 event field/type maps were compared against their exact pinned
`pkg/events/core.go` definitions, with all 11 matching. Upstream integration
examples (`tests/integration/event_filters_test.go`) and decoder/process benchmark
fixtures were inspected for corroboration; none were run or relabeled as project
captures. All project fixtures are explicitly authored synthetic examples.

## Selected input profile and common context

This is a narrow native JSON **system-event** profile, with numeric syscall args
before optional symbolic argument parsing. Parsed flag/type strings from other
output profiles are preserved as malformed/unavailable, not coerced into outcomes.
`eventName` selects the contract; `eventId` (upstream string-encoded int) is retained,
not treated as a cross-architecture identity. `args` is an ordered array of
`{name: string, type: string, value: typed JSON}` and `argsNum` is an integer count.
Unknown keys/args are retained. Duplicate JSON keys or argument names, wrong
recognized types and inconsistent counts are malformed. Missing required binding
fields yield PARTIAL with unavailable outcome. Unknown event names are UNSUPPORTED.
Metadata-bearing collector findings/annotations remain separate and unsupported
for system-operation claims. A partial disposition is never maliciousness evidence.

The pinned `types/trace/trace.go` declares integer `timestamp`, `threadStartTime`,
`processId`, `threadId`, `parentProcessId`, `hostProcessId`, `hostThreadId`,
`hostParentProcessId`, `pidNamespace`, `mountNamespace`, `userId`, `processorId`,
`returnValue`; unsigned `cgroupId`; uint32 `processEntityId`, `threadEntityId`,
`parentEntityId`; string `processName`, `hostName`, `containerId`; `executable.path`
string, nested container/kubernetes/contextFlags and optional metadata. Other common
fields are retained in original context. No environment, executable-name or command
line value supplies process identity.

`events_pipeline.go` converts boot-clock timestamps to epoch nanoseconds, including
thread start time. Syscall events restore the entry timestamp even when emitted at
exit: **a precise completion timestamp/duration is not supplied**. Fork start-time
args use upstream type label `time.Time`; the decoder converts boot ns to epoch
`time.Time`, serialized as RFC3339 (fractional ns retained as text). This adapter
accepts that JSON representation, not unconverted boot-time integers. Event-loss,
clock calibration and collector completeness remain unproven. External source scope
must explicitly identify host, boot, collector instance, sensor and capture.
Network namespace and clock-error bounds are optional declared scope inputs, not
invented Tracee JSON fields.

## Exact selected fields, emissions and semantics

All definitions link to the immutable `core.go`; hooks refer to the pinned
`pkg/ebpf/c/tracee.bpf.c`. Each event uses the common context/process bindings above.
All defined argument fields below are recognized; the required subset is the
minimum needed by this successor's specific operation predicate, not a claim that
all optional upstream fields are always emitted.

### `execve`

[Definition](https://github.com/aquasecurity/tracee/blob/b40e7f3f89ade93b7f480b9007ab8aafeb978472/pkg/events/core.go#L1823). Emission: `syscall__execve_enter / syscall__execve_exit`.

Fields: `pathname: string`; `argv: []string`; `envp: []string`.

Required binding args: `pathname`.

Time: syscall entry epoch ns for both records. Semantics: zero is entry/request only; negative errno is failed exit; interrupted/restart values incomplete.

Limitations: No success inferred from zero. Successful exit is suppressed. No automatic correlation to sched_process_exec.

### `sched_process_exec`

[Definition](https://github.com/aquasecurity/tracee/blob/b40e7f3f89ade93b7f480b9007ab8aafeb978472/pkg/events/core.go#L12108). Emission: `sched_process_exec raw tracepoint + submit tail`.

Fields: `cmdpath: string`; `pathname: string`; `dev: uint32`; `inode: uint64`; `ctime: uint64`; `inode_mode: uint16`; `interpreter_pathname: string`; `interpreter_dev: uint32`; `interpreter_inode: uint64`; `interpreter_ctime: uint64`; `argv: []string`; `interp: string`; `stdin_type: uint16`; `stdin_path: string`; `invoked_from_kernel: bool`; `prev_comm: string`; `env: []string`; `pwd: string`.

Required binding args: `pathname`.

Time: hook epoch ns. Semantics: execution observed, SUCCESS only at kernel image-execution layer.

Limitations: Constant returnValue 0 is not used as proof. Application completion, authorization, benignness and download completion unknown.

### `sched_process_fork`

[Definition](https://github.com/aquasecurity/tracee/blob/b40e7f3f89ade93b7f480b9007ab8aafeb978472/pkg/events/core.go#L12067). Emission: `sched_process_fork raw tracepoint`.

Fields: `parent_tid: int32`; `parent_ns_tid: int32`; `parent_pid: int32`; `parent_ns_pid: int32`; `child_tid: int32`; `child_ns_tid: int32`; `child_pid: int32`; `child_ns_pid: int32`; `parent_process_tid: int32`; `parent_process_ns_tid: int32`; `parent_process_pid: int32`; `parent_process_ns_pid: int32`; `leader_tid: int32`; `leader_ns_tid: int32`; `leader_pid: int32`; `leader_ns_pid: int32`; `parent_start_time: time.Time`; `start_time: time.Time`; `parent_process_start_time: time.Time`; `leader_start_time: time.Time`.

Required binding args: `child_tid`, `child_pid`, `start_time`.

Time: hook epoch ns; argument start times are epoch RFC3339 strings. Semantics: task creation observed; child_tid == child_pid distinguishes process from thread.

Limitations: Optional process-tree-only args are removed upstream. Child lifetime reference is not automatically unified with the processEntityId namespace.

### `sched_process_exit`

[Definition](https://github.com/aquasecurity/tracee/blob/b40e7f3f89ade93b7f480b9007ab8aafeb978472/pkg/events/core.go#L12157). Emission: `sched_process_exit raw tracepoint`.

Fields: `exit_code: int32`; `signal_code: int32`; `process_group_exit: bool`.

Required binding args: `exit_code`, `process_group_exit`.

Time: hook epoch ns. Semantics: termination observed; process_group_exit true supports group termination, false only thread.

Limitations: exit_code is shifted kernel exit status, not generic returnValue. signal_code is conditionally emitted only for PF_SIGNALED; absence remains absent. Group-exit may appear on simultaneous thread exits.

### `openat`

[Definition](https://github.com/aquasecurity/tracee/blob/b40e7f3f89ade93b7f480b9007ab8aafeb978472/pkg/events/core.go#L6973). Emission: `raw syscall entry/exit tails; sys_exit_submit`.

Fields: `dirfd: int32`; `pathname: string`; `flags: int32`; `mode: uint16`.

Required binding args: `dirfd`, `pathname`, `flags`, `mode`.

Time: entry epoch ns, emitted at exit. Semantics: nonnegative return is returned FD; negative errno failure; missing return unknown.

Limitations: Does not prove creation, reading, content identity, durability or authorization. Relative pathname has dirfd context only.

### `read`

[Definition](https://github.com/aquasecurity/tracee/blob/b40e7f3f89ade93b7f480b9007ab8aafeb978472/pkg/events/core.go#L261). Emission: `raw syscall entry/exit tails; sys_exit_submit`.

Fields: `fd: int32`; `buf: trace.Pointer`; `count: uint64`.

Required binding args: `fd`, `count`.

Time: entry epoch ns, emitted at exit. Semantics: nonnegative return is read byte count (zero may be EOF/zero request); negative errno failure.

Limitations: count is requested bytes, not returned bytes. FD may be a socket/device/pipe. No payload read by adapter; buf is a pointer.

### `write`

[Definition](https://github.com/aquasecurity/tracee/blob/b40e7f3f89ade93b7f480b9007ab8aafeb978472/pkg/events/core.go#L288). Emission: `raw syscall entry/exit tails; sys_exit_submit`.

Fields: `fd: int32`; `buf: trace.Pointer`; `count: uint64`.

Required binding args: `fd`, `count`.

Time: entry epoch ns, emitted at exit. Semantics: nonnegative return is reported written bytes; negative errno failure.

Limitations: Partial writes retained; no durable storage or application completion claim. Returned bytes exceeding requested count are conflicting.

### `connect`

[Definition](https://github.com/aquasecurity/tracee/blob/b40e7f3f89ade93b7f480b9007ab8aafeb978472/pkg/events/core.go#L1361). Emission: `raw syscall entry/exit tails; sys_exit_submit`.

Fields: `sockfd: int32`; `addr: SockAddr`; `addrlen: int32`.

Required binding args: `sockfd`, `addr`.

Time: entry epoch ns, emitted at exit. Semantics: zero supports connect syscall success; negative errno failure; EINPROGRESS/EALREADY incomplete.

Limitations: No transport protocol/local tuple/netns in event; no application session or TCP-handshake claim from generic connect success. Interrupted/restart results incomplete.

### `security_file_open`

[Definition](https://github.com/aquasecurity/tracee/blob/b40e7f3f89ade93b7f480b9007ab8aafeb978472/pkg/events/core.go#L12455). Emission: `kprobe entry at security_file_open`.

Fields: `pathname: string`; `flags: int32`; `dev: uint32`; `inode: uint64`; `ctime: uint64`; `syscall_pathname: string`.

Required binding args: `pathname`.

Time: hook epoch ns. Semantics: open request/security-hook observation; outcome unavailable.

Limitations: Hook is not open completion. dev/inode/ctime are reported metadata, not persistent content identity; no read inferred.

### `security_socket_connect`

[Definition](https://github.com/aquasecurity/tracee/blob/b40e7f3f89ade93b7f480b9007ab8aafeb978472/pkg/events/core.go#L12540). Emission: `kprobe entry at security_socket_connect`.

Fields: `sockfd: int32`; `type: int32`; `remote_addr: SockAddr`.

Required binding args: `sockfd`, `type`, `remote_addr`.

Time: hook epoch ns. Semantics: connection attempt/request; outcome unavailable.

Limitations: type is socket type, not transport protocol. Remote tuple only. LSM entry does not imply allow/deny or connection completion.

### `socket_accept`

[Definition](https://github.com/aquasecurity/tracee/blob/b40e7f3f89ade93b7f480b9007ab8aafeb978472/pkg/events/core.go#L13560). Emission: `syscall__accept4 tail after accept/accept4; saved security_socket_accept arguments`.

Fields: `sockfd: int32`; `local_addr: SockAddr`; `remote_addr: SockAddr`.

Required binding args: `sockfd`, `local_addr`, `remote_addr`.

Time: hook emission epoch ns. Semantics: socket local/remote state observation; operation outcome unavailable.

Limitations: Source submits constant 0 without reporting actual accept syscall return. sockfd is listening FD, not returned accepted FD. No protocol/netns field.

## Address decoding and conservative associations

`SockAddr` values are JSON objects with string-valued fields. AF_INET uses
`sa_family`, `sin_addr`, `sin_port`; AF_INET6 uses `sa_family`, `sin6_addr`,
`sin6_port`, `sin6_flowinfo`, `sin6_scopeid`. AF_UNIX uses `sun_path` and remains
opaque/non-IP for this link interface. The exact decoder spelling `sin6_scopeid`
is retained. Address family and both endpoint roles are preserved when available.
Ports are normalized only after range checks. Protocol is unavailable on selected
socket records: even SOCK_STREAM is not automatically TCP. No selected JSON event
has a network-namespace field. Declared collection scope is explicitly labeled.

`socket_accept` is used only as full-tuple socket evidence, not a completed-accept
claim. For synthetic endpoint–Zeek proposals, local=Zeek responder and remote=Zeek
originator. Transport and shared-namespace/no-NAT placement require explicit declared
assumptions. IPv6 link-local candidates without interface/zone binding are insufficient.
Requests with only a remote address never gain a fabricated local tuple.

## Identity and outcome limits

Process references bind host/boot/collector plus host PID and source processEntityId.
Upstream `HashTaskID` is a 32-bit Murmur hash of ID and a start time rounded down to
100,000,000 ns in this revision. It is not collision-free. Observed contradictory
leader start times mark a reference CONFLICTING and prevent outcome claims.
Otherwise references remain explicitly SOURCE_HASH_SCOPED_COLLISION_POSSIBLE;
absence of detected conflict does not prove uniqueness. Missing IDs do not fall
back to PID or processName. Thread and parent source identifiers remain separate.
Namespace PIDs and mount/PID namespace observations are preserved without equating
them to host IDs. An exec observation creates an occurrence-bound image revision
reference, not automatically a new process. Duplicated source occurrences remain
distinct; multiple image observations are not proof of distinct real executions.
No stitching across collector restarts or changed identity hashes is attempted.

Fork child lifetime IDs retain child host/namespace PID/TID and exact start-time
representation. They do not silently substitute for processEntityId; children with
later reported parent context can enter bounded views. A parent reference with no
own observation remains explicitly limited context, not an invented process record.

File/socket references are occurrence-scoped with process binding. Paths alone do
not identify file objects or content. Even dev/inode/ctime are retained evidence,
not a universal content or persistent object key. No open/read/write/accept records
are joined across FD lifetimes: dup/close/inheritance are outside this adapter.
Connect successes are syscall-layer only; reported write bytes are not durability.
Interrupted/restart/asynchronous returns remain incomplete, conflicting quantities
remain conflicting, and missing outcomes stay unavailable. Unknown hook return
values inconsistent with pinned constant-zero emission are recorded as conflicting.
No source hook or generic zero is promoted into completion by itself.

## Privacy and source trust

Exec events can contain argv, env/envp, executable/interpreter/stdin/pwd paths and
other attacker-controlled literals. File events can expose paths; socket events
can expose addresses, ports and UNIX socket paths. The future scope must exclude
exec-environment capture (`OPT_EXEC_ENV`), file capture, payload capture and broad
unrelated process collection. Use clean synthetic arguments/paths and explicit
process/cgroup and event restrictions in a separately authorized lab. The offline
adapter preserves provided fields and labels mapped source strings
ATTACKER_INFLUENCEABLE; it does not sanitize evidence into trusted instructions.
Preservation does not authorize future collection of additional sensitive fields.
Raw bytes stay local and ignored. Kernel/collector truth is an assumption, not a
verified security guarantee; no independent live adjudication occurred here.

## Source/implementation disagreements handled explicitly

The version-matched syscall overview describes dedicated kprobes generically, while
the selected `core.go` dependencies and C implementation show raw syscall entry/exit
tails. This contract follows the implementation. The process hash implementation
rounds start time despite the public type comment's shorter hash description.
`socket_accept`'s name and generic zero do not establish successful syscall return.
Optional `signal_code` and environment/process-tree fields are not manufactured
when absent. These limitations are part of the selected contract, not repaired
upstream behavior.
