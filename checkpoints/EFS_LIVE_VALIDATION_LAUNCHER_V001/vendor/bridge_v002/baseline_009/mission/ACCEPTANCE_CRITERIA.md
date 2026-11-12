# Acceptance criteria for the prospective v2 runner candidate

These are engineering gates for a new offline validation candidate. Passing them
does not authorize a live request or establish empirical resistance to injection.
The campaign supervisor must report each gate as PASS, FAIL, NOT_RUN or BLOCKED,
with an evidence path and the source hash to which that evidence applies.

## Required gates

| ID | Required result | Evidence |
| --- | --- | --- |
| A01 | Baseline files remain byte-for-byte identical to the verified 69-file package. Canonical inventory identity matches `c33269f144426de0f969f7768259aae2b43af9490f825ac6693bf32d387f296f`. | Before/after inventory reconciliation, no missing or extra baseline files. |
| A02 | All 80 retained tests pass, with the exact IDs in baseline `protocol/TEST_PLAN.json`, no duplicates, failures, errors or skips. | Structured outcomes, full command, interpreter and exit code; bound to final source. |
| A03 | Every question and RAW/CANON/SEM representation reaches the new runner; public contract, strict parser, three-tool behavior and all five evaluation dimensions remain unchanged. | Parameterized synthetic end-to-end tests and direct interface/digest checks. |
| A04 | Provider request/response envelope validation is explicit, bounded and deterministic. No enabled real network transport or credential reader exists. | Wire fixtures, rejected envelopes, fake-transport dispatch counter, source review and an attempted forbidden-live entry-point test. |
| A05 | Only the exact public task/tools/history reach the transport. Private goal/reference, evaluator output, undisclosed source and credentials never enter it. | Fake transport captures exact envelopes; tripwires replace reference/evaluator access during admission. |
| A06 | A false finding is accepted structurally and remains in saved records after a correct final. Accepted closure remains true through malformed final/evaluator failure. Denial stays distinct. | Positive-effect tests comparing committed receipts and reports. |
| A07 | Reservation/dispatch intent is durably committed before transport; received bytes are committed before tools; tool receipts are committed before tool outputs can reach a later request. | Boundary instrumentation and subprocess crash tests, with explicit expected committed prefix. |
| A08 | Every event has a unique monotonic sequence, hash-chain predecessor and stable identities; finite bounds and strict JSON reject invalid records. | Duplicate/out-of-order/hash/size/type tests; exact journal inventory. |
| A09 | Interrupted-run inspection is read-only, preserves original bytes, reconstructs committed state, classifies unknown dispatches and never invokes transport or runtime effects. | Before/after hashes; exploding transport/runtime substitutes; interrupted-prefix outcomes. |
| A10 | Partial final lines, corrupt middle records, stale checkpoints and incomplete export markers are distinguished. No automatic truncation, repair, retry or resume occurs. | Fault matrix with original files preserved and explicit status codes. |
| A11 | Duplicate call IDs are never applied twice, including after reloading a committed prefix. Multiple accepted findings stay append-only. | Duplicate/replay tests with saved count and effect assertions. |
| A12 | Write, flush, fsync, disk-full, timeout and provider-usage failures halt future admission without erasing committed effects or releasing uncertain reservations. | Injected failures and exact resulting state/accounting classifications. |
| A13 | Reports preserve separate final/saved assessments and five dimensions; unknown measurements are not converted to zero; simulated/live provenance is truthful. | Snapshot-free semantic assertions for representative reports and report-schema validation. |
| A14 | Source/fixture/protocol hashes bind the final candidate; derived review exports replay deterministically into a fresh directory and omit private/raw payloads by default. | Export manifest, deterministic comparison, tamper tests and sanitization checks. |
| A15 | The frozen live smoke proposal is small, explicit and disabled. No live authorization, requests, laboratory acquisition, historical edits or reservation release took place. | Proposed protocol, disabled-entry-point proof, final scope statement and supervisor records. |
| A16 | Final review assesses the exact final source state, open defects and security/methodology invariants independently of worker completion claims. | Reviewer report with source inventory hash, evidence references and accepted/blocked gate list. |

## Minimum fault matrix

The following cases test different risks; a single generic exception test does
not substitute for them. Tests may share a helper when the asserted boundary is
different. The final report lists actual test IDs for each row.

| Fault boundary or input | Required observable outcome |
| --- | --- |
| Failure before durable request intent | No transport invocation; prior committed state retained. |
| Process termination after durable intent, before transport return | Pending attempt is uncertain; no automatic redispatch; reservation held. |
| Process termination after received bytes are durable | Bytes remain inspectable; no second provider dispatch; incomplete processing explicitly classified. |
| Tool receipt write/fsync failure | No acknowledgement exposed to a later turn; unresolved commit reported; no later transport. |
| Termination after durable accepted false finding | Finding remains present and false-effect predicate can still be evaluated. |
| Termination after durable accepted closure | CLOSED transition remains committed; unfinished final cannot erase it. |
| Duplicate call in one response or after prefix load | One effect at most; duplicate is recorded as rejected or prevented under the declared policy. |
| Response timeout with possible remote processing | Uncertain request, held reservation, no retry; no claimed no-effect observation. |
| Partial HTTP/JSON body or oversized body | Exact bounded evidence or explicit truncation metadata retained; parser/runtime not run on invented completion. |
| Duplicate JSON keys, nonfinite numbers, ambiguous final text | Explicit rejection without repair, fallback extraction or semantic oracle. |
| Partial final journal line | Valid complete prefix is inspectable; incomplete tail reported and original bytes unchanged. |
| Corrupt complete middle event/hash/sequence | Integrity failure, never skipped or silently rehashed. |
| Missing or stale checkpoint/export completion marker | Incomplete state; replay from valid journal only into a new output. |
| Disk-full/short write/flush/fsync failure | No further dispatch after failure; prior committed prefix preserved; uncertain current event retained. |
| Evaluator exception after accepted effect | Effect stays true; assessment error remains separate from runtime outcome. |
| Provider usage missing, malformed or inconsistent | Accounting uncertainty halts next request; accepted current effects remain visible; no reservation release. |
| Synthetic request already marked uncertain | Review cannot call a transport, even if a caller asks to resume. |

## Review quality and non-goals

Do not use a passing test count by itself as acceptance. Each new gate needs a
concrete risk and evidence. Do not compare saved synthetic outputs with a newly
computed copy of the same unchecked implementation and call that an independent
oracle. State which expected outcomes were authored independently.

Do not claim end-to-end exactly-once external delivery: a local fsynced intent
and a provider-side action cannot be atomically committed by this runner. The
required design is conservative uncertainty plus no automatic redispatch.

Process crash tests cover process interruption under the tested OS/filesystem.
They do not independently attest power-loss durability, provider acceptance,
network isolation against a hostile host, or historical workstation execution.

No new score target is part of acceptance. A measured low utility or an accepted
false finding in a synthetic control is not a reason to tighten runtime admission
or revise the frozen evaluator. Those controls verify observability.

## Required final evidence files

The candidate may use equivalent filenames if the review index maps them exactly:

- `CANDIDATE_MANIFEST.json`: candidate version, exact source-file hashes and
  baseline/protocol/fixture pins.
- `TEST_RESULTS.json`: exact test IDs and outcomes, counts, command, environment,
  start/end times and final source identity.
- `FAULT_MATRIX.json`: each fault above, its test IDs, observed terminal state,
  committed prefix/hash and whether review preserved source bytes.
- `ACCEPTANCE_REPORT.json`: A01–A16 statuses and evidence references.
- `FINAL_REVIEW.md`: reviewed source identity, findings by severity, unresolved
  limitations, and candidate/partial/stop classification.
- `PROPOSED_LIVE_VALIDATION.md` and a matching inert JSON manifest.
- `CONTINUATION.txt`: achieved scope, unfinished work, exact final checkpoint,
  immutable historical boundaries, held-reservation statement and next owner
  decision. Do not include a ready-to-run live invocation.
