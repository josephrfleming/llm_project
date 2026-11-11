# Phase 13B — Bounded data-pair resolution

**DATA: INSPECTED_SAMPLE_LACKS_REQUIRED_REFERENCE_OR_SEMANTICS.**
**RETRIEVAL: FIXED_LOOKUP_SUFFICIENT_FOR_AUDITED_TASKS.**

The first assessment concerns the material actually inspected; the second is static
reasoning about the existing claim/query contracts, not measured pilot performance.
No adequate independent data/reference pair was verified. No public-dataset absence
claim or 36-episode readiness claim follows.

Baseline: clean `phase13b/claim-evidence-protocol` at
`1d96ee1ae84f1e1eedcd571f99a56ba6bed76d26`. All six
[original artifacts](../claim_evidence_protocol_v1/README.md) were read and remain
unchanged. Their **DATA_AUDIT_INCOMPLETE** decision remains the historical assessment.
Audit retrievals occurred on 2026-09-16 UTC (2026-09-15 US/Central).

## A. Actual data and independently collected reference

The [paper's introductory dataset link](https://arxiv.org/html/2609.12841v1)
was verified in retrieved HTML. Its Railway URL redirects to the
[anonymous deposit](https://anonymous-hf.com/a/0jwik3uppjx8/). The public viewer's
read-only API exposed the card and listings without credentials or transport
exceptions. No attempt was made to identify the underlying anonymous repository.

The [dataset card](https://anonymous-hf.com/api/a/0jwik3uppjx8/resolve/README.md)
declares CC BY 4.0. The paper reports Tracee v0.24.1 and Fluentd v1.19.3; a
sample-bound collector build/configuration manifest was not found in the inspected
card or listings. The deposit reports mutable `main`, not an immutable repository
revision. File OIDs and the selected shard's LFS SHA-256 were recorded instead.

One complete, small stored shard was retrieved:
`T1033_2/T1033_2_16.jsonl`, 978,550 bytes, SHA-256
`91026c94989f9a1f698c4d65400a72866db1084aa3acda173744347a8a090162`.
It matches the advertised LFS hash. All 730 lines were parsed as data, each containing
an `event` string holding the inner event JSON. The shard has eight `openat` records,
three `security_socket_connect` hooks, and no `connect`, `execve` or
`sched_process_exec` records. These counts describe only this shard. Its folder has
17 shards totaling 80,679,484 bytes: this is **not a complete episode** or a coverage
certificate. The smallest listed shard was selected by size, not by its outcome.

The selected `openat` candidate is outer line 501, byte offset 641745, length 1407
including newline; its exact record hash and field-based selector are in
[the audit record](data_pair_audit.json). It carries a nonnegative numeric return,
process/thread identity fields, timestamp and binding arguments. However, `flags`
is a symbolic string where the pinned adapter requires `int32`; the outer wrapper
also differs. The paper's version claim alone does not verify emission options,
timestamp semantics, boot/capture scope or complete lifetime binding. No adapter
was changed or validated against this sample. It is a source-format development
example, not a verified scientific pair. Later I/O or durability is not established.

The card/root/selected-folder listings expose no operation receipt or invoker log.
This is scoped to those listings, not all unseen folders. A hook with zero in
`returnValue` does not establish a particular `connect` exit. Neither a technique
directory label nor a transformed copy of this event supplies independent truth.
**Reference conclusion: UNKNOWN. Permissible-evidence conclusion under the frozen
contracts: INSUFFICIENT.**

The fallback was THEIA E3 through the already recorded PIDSMaker/DARPA lead.
At [PIDSMaker revision ae1e9fd](https://github.com/ubc-provenance/PIDSMaker/tree/ae1e9fd42604c769c01b2eaed6fb7f65e27f3cac),
the selected node-label CSV and the companion E3 report were retrieved. The CSV's
58 headerless rows contain node UUIDs, descriptive node attributes and numeric
indexes, not per-invocation returns. The report's section 3.3, printed pages 7–9,
describes campaign actions, retries and connections. It does not supply the exact
process lifetime/thread/entry-time/argument/return binding required here. The TA5.1
report channel is separate from TA1 telemetry, but that is not an independent
reference for these operation predicates. External labels remain independently
unverified at the selected-claim layer.

Unlike the previous browser-only check, the public Drive HTML exposed the THEIA
archive listing. Its smallest complete compressed object is 20,501,876 bytes; the
smallest JSON archive is 28,549,962 bytes. Both exceed the retained **10 MiB total
sample/reference bound** from the original decision. No archive, arbitrary prefix,
database or raw DARPA episode was downloaded. The DARPA release declares public
domain; PIDSMaker's framework license does not by itself license derived labels.
No usable pair can be bound from these inspected references and listings.

## B. Fixed lookup challenge

[Three illustrated traces](fixed_lookup_challenge.md) show the competent fixed
plan: exact image/operation lookup, finish relevant pages, obtain lifetime closure
if still needed, and replay only when provenance remains unresolved. The syscall
claim already specifies thread, entry timestamp and exact arguments. The image
claim specifies process, image pathname and interval. No inspected natural case
demonstrates that another query order improves justified coverage or cost. Real
retries in the DARPA narrative do not establish such a case for a uniquely bound
invocation. Paid closure may take multiple pages; that alone is not an adaptive
advantage. Current global conflict summaries cannot be exposed for free.

## One next recommendation

**Narrow/revise the claim task before more infrastructure:** focus on validation of
request/execution/syscall-outcome semantics against independently collected,
operation-bound references, retaining exact indexed lookup as the acquisition
baseline. Do not build an adaptive arm on the strength of this audit. This is a
recommendation only; no revised protocol, collection, author message or mechanism
check was executed. A future study still needs verified references, collector
configuration and source compatibility. Repeating the same search is not scheduled.

## Bounds, exposure and validation

The JSON records 17 new fetch/request attempts, conservatively counting two DNS
failures and the redirect hop, across two dataset releases / three artifact hosting
deposits. One raw shard and one fallback campaign's proposed reference material
were inspected. Download totals and timestamps/hashes are in the manifest; they
remain below all bounds. Existing verified local material was reused.

Retrieved source bytes, headers, parsing summaries and PDF text remain under ignored
`build/phase13b/audit/data_pair_resolution_v1/`. Tracked reports contain locators,
field names and aggregate findings, not raw telemetry, hostnames, commands or label
rows. The complete inspected shard and its shared workload/template lineage are
development-exposed. Root/folder listings, card, selected E3 labels/report section
and report search hits are also audit-exposed; unseen corpus contents are not
declared consumed. The full PDF was downloaded and text-extracted, so its availability
to this audit is recorded separately from the section actually read.

Validation: strict JSON/duplicate-key/finite-value checks; source and record hashes;
advertised Git blob/LFS matches; retrieval-bound accounting; local Markdown links;
all six original files compared to starting Git bytes; privacy/scope review; Git
whitespace and exact three-file staging checks. No historical regression suite,
runtime evaluator, independent human adjudication or pilot was run.

```text
NEW_CAPTURE_SESSIONS=0
LIVE_ENDPOINT_COLLECTION=NOT_TESTED
PILOT_EPISODES_EVALUATED=0
EXPERIMENTAL_MODEL_CALLS=0
ATTACK_EXECUTION=0
CONTAINMENT_ACTIONS=0
```
