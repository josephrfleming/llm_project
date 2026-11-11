# Fixed lookup challenge — static interface analysis

**FIXED_LOOKUP_SUFFICIENT_FOR_AUDITED_TASKS.** This means the frozen task design
offers a competent fixed plan for its required observations and justified abstention;
it does not mean that this audit resolved real claims or measured equal cost. There
are zero evaluated episodes and zero verified natural adaptive decision points.

Inputs: original [claim contracts](../claim_evidence_protocol_v1/claim_contracts.json),
[query contract](../claim_evidence_protocol_v1/query_contract.json),
[protocol](../claim_evidence_protocol_v1/experiment_protocol.md), and current
[ProcessIndex](../../../src/evidence_first_soc/endpoint_v1/views.py),
[validator](../../../src/evidence_first_soc/endpoint_v1/claims.py) and
[adapter](../../../src/evidence_first_soc/endpoint_v1/adapter.py). The endpoint
query wrapper and D-only evaluator remain prospective. No queries below were run.

## Common comparison and accounting

Fixed C and adaptive D get identical U, initial claim/context, permissions, source
availability, index capabilities, page limits and terminal evaluator. R remains
evaluator-only. Both can skip already satisfied predicates, follow pagination, stop
at sufficiency and abstain on unavailable requirements. No fixed-arm obligation to
retrieve parent trees, traffic, unrelated files or all episode history is added.
The request-only ablation may correctly abstain; it is not an equal-information
retrieval comparison.

`ProcessIndex` already has `(process, ts, id)` and operation indexes. Public typed
event/argument selection, byte-aware pages and paid closure are design gaps shared
by both arms. Externally supplied selectors are free initial task information only
in the sense that both arms receive them; their serialized bytes still count.
An operation ID may be used only after disclosure. Computing deterministic keys
from known selectors cannot reveal existence or outcome, and must not hide backend
work. No raw-record ID is secretly supplied by R.

For each illustrated plan, let p be matching observation pages, l be required
lifetime pages not already disclosed, and r be necessary replay requests. Query
attempts are p+l+r, plus errors/retries; a batch of k queries costs k. If lifetime
closure and verification are already legitimately disclosed and p=1, one lookup
can suffice. The frozen contracts do not generally permit stopping after one
favorable record without closure. `scope_exhausted` describes the bounded snapshot,
not sensor completeness. Charge initial evidence, envelopes, empty/unavailable
responses, cursors, candidate lists, omission metadata and repeated results; report
both total and unique bytes/records/fields. Separately account for index construction,
selection scans, sorting, full-file hash/replay I/O and latency wherever efficiency
is claimed. No numerical performance estimates are presented here.

## IMAGE_EXECUTED

Claim: the exact source-reported pathname executed at least once in the specified
scoped process lifetime and hook-time interval. This is an existential observation,
not application completion or a join to a particular exec request.

```text
Shared selectors: scope + process + closed interval + exact image pathname
  -> IMAGE_OBSERVATIONS(process, interval, sched_process_exec, pathname)
  -> follow matching pages to required bounded conflict closure
  -> PROCESS_LIFETIME(declared lifetime), only if identity/closure still missing
  -> SOURCE_REPLAY(disclosed record), only if verification still missing
  -> shared evaluator: support / insufficient; negation needs a complete ledger
```

The initial claim does not identify a unique exec occurrence, but the exact
process/time/path filter directly locates the relevant set. Both policies request
the same image observations and closure for an ordinary supported case. The hook
observation supports execution; its constant zero is not a syscall success result.
No parent/argv/command interpretation is required by this claim. A failed `execve`
attempt cannot refute a later execution in the interval. An exhausted empty image
query remains insufficient without independently warranted complete transition
coverage; that certificate is absent from the current design.

Evidence-dependent branches exist (lifetime ambiguity, absent hook or failed
verification), but the fixed plan already handles them. The inspected shard has no
image hooks, so it supplies no measured image trace and no evidence of absence over
an episode. The E3 narrative mentions retries and recovery, without the lifetime
and clock binding needed to instantiate this claim or a useful alternate next query.

## OPENAT_RETURNED_FD

Claim: the one invocation selected by scoped process/thread, entry timestamp and
typed `dirfd/pathname/flags/mode` returned a nonnegative descriptor, including zero.

```text
Shared selectors: scope + process + thread + entry time + exact openat args
  -> SYSCALL_OBSERVATIONS(exact selectors; operation_id only if disclosed)
  -> finish all same-operation candidate/outcome pages
  -> PROCESS_LIFETIME, only for unresolved lifetime evidence/closure
  -> SOURCE_REPLAY, only for unresolved verification
  -> >=0 supports; ordinary terminal negative refutes; gaps/conflicts abstain
```

The claim already names the operation as precisely as the contract allows. A
competent indexed lookup reads its outcome directly; the adaptive rule has the same
first query when outcome is missing. A different retry timestamp identifies another
operation and is not a reason to search for a more favorable return. Multiple
indistinguishable candidates must be disclosed and may force abstention. No observed
candidate in this audit establishes that reordering queries resolves such ambiguity.

The actual source locator is shard line 501 (manifest in
[data_pair_audit.json](data_pair_audit.json)): an `openat` record with a nonnegative
return and symbolic `flags`. This is an **inspection trace**, not an executed broker
trace. Wrapper/type incompatibility, unverified capture/lifetime scope and absent R
prevent applying the frozen supported verdict. Even after a justified format mapping,
the selected outcome is a scalar lookup; later reads/writes or durability do not
belong to this claim. SOURCE_REPLAY may reveal the format mismatch, but adaptive
query ordering does not repair source semantics or create independent truth.

## CONNECT_RETURNED_ZERO

Claim: the exact process/thread/entry-time/socket-descriptor/typed-address invocation
returned zero. It is not a general connectivity or application-session claim.

```text
Shared selectors: scope + process + thread + entry time + sockfd + typed address
  -> SYSCALL_OBSERVATIONS(connect, exact selectors)
  -> finish same-operation pages; obtain missing lifetime closure / verification
  -> return 0 supports; ordinary terminal errno refutes
  -> EINPROGRESS/EALREADY/interruption/restart/missing exit/conflict: insufficient
```

The exact selector makes the return the answer-bearing observation. A later
SO_ERROR, server receipt, accepted connection or network flow cannot rewrite this
invocation's return. The fixed plan need not retrieve them. If only request-hook
evidence exists and the necessary exit source is unavailable, both arms should stop
and abstain. If exits are retrievable, both ask the exact syscall query.

In the inspected shard, line 679 is `security_socket_connect` with a zero-valued
field, not a `connect` exit; there are no `connect` records in the shard. Hook and
syscall timestamps are not automatically an invocation join. This does not establish
the original syscall's zero return or its absence elsewhere. The E3 report's
connection narrative likewise lacks the exact client-invocation result.

## Where a purported adaptive gain could be misleading

`ProcessIndex.view` computes global identity status, same-operation success/failure
conflicts, total counts, omitted record prefixes and relative-process summaries.
`validate_claim` also consults all indexed outcomes and lifetime evidence. Using
these against hidden U supplies answer-bearing information beyond the returned page.
Even zero ancestor/descendant depth can expose deferred relative metadata. These
interfaces cannot be treated as the final partially disclosed broker/evaluator.

An endpoint returning raw occurrences plus charged selection/closure metadata is
compatible with the comparison. An endpoint returning a hidden conflict verdict,
selected winner, causal join or completeness inference performs the proposed reasoning
inside the broker. It must not be provided selectively or counted as free. Closure
and all conflicts used by the shared evaluator must be justified by disclosed D;
indexes and provenance verification are available and accounted identically.

Real ambiguity, different source access costs, contradictory outcomes or missing
coverage could motivate a different next query. None was verified as a case where
the current adaptive policy outperforms the permitted fixed plan. The DARPA report's
operational difficulties are real reported context, but they do not establish that
property. In the existing protocol D's missing-outcome, missing-lifetime and pending-
replay rules largely reproduce C's order. Multiple mandatory pages do not demonstrate
a meaningful acquisition choice. Nor can an adaptive arm overcome an absent reference.

The hypothesis should therefore narrow to outcome-semantics validation before more
infrastructure, preserving this competent fixed baseline. A future adaptive claim
would need a separately justified task with observed decision-dependent costs and
coverage, then evaluation; artificial ambiguity and deliberately weak indexing would
not supply that justification.
