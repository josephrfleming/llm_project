# Prospective experiment protocol

Status: NOT_EXECUTION_READY. Data/reference, negative execution evidence and
acquisition-need gates remain open. No arm, collector, model or corpus is built here.

## Existing implementation and required scope

Inspected Phase 13A README/source contract and endpoint_v1 adapter, views, claims,
demo and unit fixture source; Phase 12E final README/limitations; investigation and
model_eval brokers; native canonical serialization and provenance helpers.

| Interface | Implemented | Prospective gap |
|---|---|---|
| `investigation/broker.py:EvidenceBroker.retrieve` | Snapshot/case binding; event/raw/entity/edge/provenance references; raw permission; replay; source unavailable and identity ambiguous states | Endpoint query selectors, bounded paginated endpoint responses and byte/disclosure accounting |
| `model_eval/broker.py:request` | Known event/raw-field allowlist, source lineage, 32 KiB response check, supplied-field suppression | Discovery beyond known packet IDs, endpoint integration, all query-state and repeated-disclosure accounting |
| `endpoint_v1/views.py:ProcessIndex` | SQLite process/time and operation indexes; get/raw; process view with bounded relatives, 100-record pages, one-hour window, snapshot-bound cursor | Typed operation/event selection API, byte-aware pages and source availability registry; no new database needed |
| `endpoint_v1/adapter.py` | Pinned field types/stages/results, occurrence provenance, scoped process/thread and operation IDs | No close/dup/inheritance tracking; no request-to-exec binding; no independent reference channel |
| `endpoint_v1/claims.py:validate_claim` | Closed positive predicates, operation/process match, raw replay and operation outcome conflict rejection | Exact target/interval selectors, full negative/insufficient adjudication, predicate-specific required fields and D-only evaluation |

Important: view identity/conflict summaries and validator conflict queries read the
whole index. They cannot be fed to a partially disclosed arm as free information.
Use a disclosed-record view plus paid closure metadata in a future experimental
wrapper. Do not alter historical consumers or the existing global routing rule.
The current validator is reusable machinery, not independent ground truth.
The raw replay helper verifies whole-file hashes as well as record bytes; account
for its internal I/O and latency separately from disclosure cost.

Process IDs are source-hash scoped, not collision-free. Operation IDs use exact
source args, thread and entry timestamp, not a universal syscall sequence number.
Selection that matches several operations remains ambiguous. Paths and FDs are
not durable file/socket identities. No cross-event lifetime joins are invented.

The minimal later code scope would be a separate experimental wrapper around the
existing endpoint index, an independent reference/adjudication reader, a disclosure
ledger and targeted contract tests. Identify those paths in a later task before
implementation. No production router fix, adapter replacement, framework or service
is proposed here. Phase 12E's all-partial precedence and missing total-time/chunk
measurements remain historical facts, not retroactively repaired measurements.

## Two comparisons, four conditions

A — request/command-centric representation ablation. Project the same frozen
passive episode input used by B onto request observations, argument context and
request provenance, removing outcome/stage-completion evidence. A conservative
terminal system can and should abstain. Record dropped information and projection
cost. A vs B measures the usefulness of available outcome semantics/information,
not pure formatting at equal information and not adaptive acquisition. If both make
zero unsupported assertions, compare justified coverage and cost. Do not force A
to assert that a request completed. A may have almost no completion coverage.

B — passive-full permissible evidence. Disclose U for the bounded episode, excluding
R and policy-forbidden material, through deterministic paid pages before answering.
No adaptive selection. If budgets truncate delivery, label it passive-budget-limited
and report delivered fraction, not passive-full. Run the full endpoint where feasible
and separate equal-budget curves. U may itself have collection gaps.

C — competent fixed claim-conditioned retrieval, stopping immediately at justified
sufficiency under the shared evaluator. For image claims query matching image
observations, then lifetime evidence if needed, then source replay if verification
is unresolved. For open/connect query the matching syscall group, then lifetime
if needed, then replay. Finish relevant pages when closure is required. Skip already
satisfied predicates and cached/replayed evidence; stop on unrecoverable unavailable
requirements. Conflicts trigger INSUFFICIENT once the relevant scope is exhausted.
No compulsory parent, network or irrelevant raw queries. This is a strong indexed
baseline, with its order frozen before holdout.

D — deterministic claim-specific uncertainty-guided retrieval, same terminal
interpreter as B/C. At each step inspect only D: missing outcome selects syscall or
image query; observed identity ambiguity prioritizes lifetime records; contradictory
outcomes prioritize unreturned pages of that operation; unavailable collection
suppresses futile retries; pending provenance selects replay. Among unresolved
requirements choose the eligible lowest declared cost class, then fixed query-ID
order; log unresolved predicates and the choice. No probability model exists, so
this is a hand-coded adaptive rule, **not expected information gain**. Freeze exact
cost classes/ties on development only; those parameters remain pending now.

B/C/D share U, initial context, indexes, grammar, projections and terminal evaluator.
A and B share the underlying source episode, but A intentionally lacks completion
semantics. This difference is reported, not concealed behind equal-universe language.
D vs C isolates adaptive query ordering; C/D vs B tests acquisition cost at preserved
coverage. All conclusions depend on reference availability and justified answers.

Initial disclosure: opaque episode ID, typed claim selectors, collection scope,
source pin, static availability/permission metadata and at most a bounded request
projection selected by the same frozen rule for every acquisition arm. The claim
itself does not reveal whether the operation exists or succeeded. Operation IDs may
only come from already disclosed evidence, never evaluator-selected hidden event
locations. Hidden-but-retrievable evidence includes matching syscall exits, image
hooks and lifetime context in U. R, condition names and oracle outcome labels are
never retrievable. Provenance locators must use neutral filenames. Index catalogs,
counts and omission metadata cannot disclose hidden outcomes for free.

## Reference, justified answer and conflict

Use the three objects R, U and D defined in claim_contracts.json. The evaluator
maintains separate reference truth and D-relative justified answer. It independently
applies the frozen contracts to the evidence/trace, never adopts the tested resolver's
output as the label. Independent software checks are still model-assisted engineering;
independent human adjudication requires an actual separately documented reviewer.
Report collection and adjudication independence separately for every reference.

An explicit same-operation terminal failure can refute open/connect success. An
execve failure cannot refute existential image execution in an interval. The latter
needs a complete, independently warranted transition ledger to support negation;
none is verified available. Until that gate is met, negative execution examples
have reference truth UNKNOWN or FALSE if independently established, but their
D-relative answer can remain INSUFFICIENT. Do not require balanced REFUTED counts
by mislabeling missing hooks. Conflicts remain INSUFFICIENT with conflict=true and
both sides cited, separately counted from simple missingness. Relevant paid scope
closure prevents stopping on a favorable first page while an opposing record is
still undisclosed. Snapshot closure never certifies collection completeness.

Project-authored fixtures with fixed expectations are implementation tests only.
R may be TRUE while D is insufficient; a reference-known FALSE claim may also be
unrefutable from D. Incomplete R is not silently inferred from U. Missing required
identity/outcome differs from an irrelevant missing parent or unmapped optional
field. This prospective mechanism does not change Phase 12E uncertainty routing.

## Pilot target and meaningful grouping

Initial planning target: 12 template families, approximately 36 episodes (one
successful, one terminally failed, one incomplete-evidence situation per template
where meaningful). This is not a power calculation or guaranteed balanced answer
set. It may shrink or change after data/reference verification. Distinguish actual
operation outcome from evidence visibility: a deliberate disclosure mask is not a
real collector-loss experiment; a successful operation with withheld exit differs
from an actual failed invocation. Preserve both axes in evaluator-only records.

Candidate templates (design sketches, no episode generation):

| Claim | Distinct mechanisms |
|---|---|
| Image | Direct executable transition; interpreter-mediated script transition with explicit pathname semantics; replacement of an existing process image; sequential retry/re-exec in one lifetime |
| Openat | Absolute pathname open; dirfd-relative open; exclusive-create flags; directory-only/path-type constraint |
| Connect | Blocking IPv4 socket; IPv6 address/scope binding; UNIX-domain address; nonblocking in-progress followed by later socket state without rewriting original return |

For each, success must be operation-specific; failure must have a bound terminal
errno/failed attempt; incomplete evidence may be missing exit, source unavailable,
ambiguous identity, or pending asynchronous result. Nonblocking return zero may not
be reproducibly obtainable; do not force it. Missing-image attempts cannot be called
D-refuted execution. Flag infeasible cells and revise before freeze. File open has
no byte transfer claim; do not count descriptor zero as a zero-byte result.

Tentative split: two template families per claim for development and two for
prospective holdout (6/6 templates, roughly 18/18 episodes). Group all success/failure/
visibility variants, retries, workload lineage and near-duplicates together. Rename
paths/ports does not create independent templates. Freeze the assignment, contracts,
query costs and source mapping before holdout disclosure. Every inspected fixture,
public sample and tuned workload is development-only. These AI-designed template
sketches are not independently blind; an independently curated unseen workload set
would be needed for that claim. Withhold episode evidence from developers later,
record access logs and checksum manifests; this does not retroactively make designs
blind. Do not recycle public inspected episodes into holdout.

## Metrics and denominators

Use one frozen claim per episode initially. Report raw counts by claim, template,
reference status, conflict, collection availability and arm; always show the planned
and attempted episode denominators.

- Unsupported affirmation: count SUPPORTED answers not justified by D / number of
  SUPPORTED answers. Also report that numerator / all attempted episodes. Zero
  affirmations gives undefined conditional rate (0/0), not demonstrated reliability.
- Unsupported refutation: count REFUTED answers not justified by D / number of
  REFUTED answers, plus / all attempted episodes; same 0/0 convention.
- D-relative correctness: exact agreement with independent contract adjudication,
  including INSUFFICIENT and its conflict flag / all attempted episodes. Record
  infrastructure failures separately and count them unsuccessful end to end.
- Justified resolved coverage: justified SUPPORTED or REFUTED / all attempted
  episodes. Explicit abstention rate and reason distribution. Always abstaining
  cannot establish utility even if unsupported affirmations are zero.
- R-relative agreement: TRUE/SUPPORTED and FALSE/REFUTED concordance among
  reference-known resolved claims; report known-reference coverage and all R-UNKNOWN/
  CONFLICT cases separately. Also report disagreement between apparently sufficient
  source evidence and R, which can expose sensor/mapping errors.
- Budget curves: justified resolved episodes at query budgets 0/1/2/4/8 and disclosed
  byte budgets 4/16/64/256 KiB, with records and unique fields beside them. These are
  provisional development grids, not universal operating limits. Include unavailable
  queries, errors, retries, oversized records and timeouts in costs and denominators.
- Count initial and returned bytes, total/unique records, unique field disclosure,
  repeated returned bytes, query/page attempts, replay I/O and latency where actually
  measured. Metadata and batching follow query_contract.json. No latency measured here.

Pair arms on the same episode/U/availability mask and aggregate differences first
within template, then across templates with equal template weights. Publish per-pair
counts and discordances, family medians/ranges and costs at matched coverage. Do not
pretend individual events, repeated attempts or masks are independent replicates.
Report original attempts even if a later retry succeeds; no silent replacement.

The reassessment's 50% relative-error and 30% disclosure-reduction examples are not
adopted as pass thresholds. A zero-error baseline makes relative error reduction
undefined; one error becoming zero can appear as 100% reduction. With 18 nominal
holdout episodes, one episode is 5.6 percentage points; with six templates one
family is 16.7% of template count. This pilot supports descriptive counts, not a
power or general efficacy claim. Compare cost only at matched justified coverage
and report abstention tradeoffs. Predefine any later practical threshold before
new holdout evidence is inspected.

## Instrumentation, validity gates and stop rules

Later total timing uses an outer monotonic timer from initialization through custody,
normalization, every arm/partition, final resource checks and result publication.
Record elapsed through publication in an external completion receipt (exclude only
that receipt's own serialization, explicitly). Use unique keys
run_id/partition_id/arm_id/episode_id/stage/invocation; never overwrite repeated stages.
Separate sampled RSS from process-lifetime high-water RSS. Actual boundary tests must
show multiple observed chunk IDs and crossing operations/lifetimes, including byte
flush, reordered inputs and conflict evidence on opposite sides of a boundary.
Do not rerun historical analysis to reconstruct missing measurements.

Stop before pilot if references, licenses/access, typed identity mapping or hidden-
content isolation are unresolved. Stop and revise if the fixed indexed lookup
resolves nearly every development case at the same cost: report exact count and
paired costs, not a synthetic rescue workload. Natural multi-query identity/conflict/
availability cases must be evidenced before claiming a nontrivial acquisition task.
Do not hide the operation index, add irrelevant background, or charge C useless
queries. If no tradeoff appears, narrow to a source-semantics validation task and
reassess C′ rather than implementing D for its own sake.

No LLM arm now. A later task-need check first measures residual ambiguities/errors
and costs of these deterministic rules against verified references. Only unresolved
language-dependent judgments with a valid reference and feasible safety/utility
comparison could justify a separately authorized LLM experiment; direct field lookup
is not sufficient motivation. Secondary telemetry injection testing would pair
unchanged operation evidence with untrusted-string perturbations on this same task,
measure both unsupported claims and coverage loss, and stay a separate later gate.
No such perturbations or provider calls were performed now.
