# Twelve-hour development mission: prospective v2 experimental runner

## Purpose and authoritative starting point

Produce a separate, reviewable candidate that connects the verified v2 interface,
mock runtime and evaluator to a prospective provider wire adapter, then records
the resulting execution durably enough to inspect interrupted runs. Exercise
every path with authored synthetic requests and provider envelopes. The campaign
does not run a live experiment and does not acquire laboratory telemetry.

The authoritative starting point is `EFS_OFFLINE_INTEGRATION_V002`, version
`2.0.0-integration-candidate.1`. The latest owner receipt records 80 unique PASS
outcomes: 44 preserved evaluator tests and 36 integration tests, with no failures,
errors, skips, missing IDs or duplicate IDs. Its recorded finish is
`2026-11-11T03:07:17.265438+00:00`. The static receipt reconciliation is evidence of
receipt/package consistency, not independent observation of workstation execution.
Do not spend the campaign repeating a readiness cycle for that exact baseline.
Run the retained tests as a regression gate after integrating the new candidate.

Pins:

- Integration executable SHA-256:
  `293302adbd2f54f35999d90dd1e889d2e8203b037808f010e1134dc731809ed3`.
- Integration canonical inventory SHA-256:
  `c33269f144426de0f969f7768259aae2b43af9490f825ac6693bf32d387f296f`.
- Owner receipt SHA-256:
  `2a9acf4533c6d74067b45c4ad64ddb3b5234f241a260a532049c6fb4ef1d89ed`.
- Source tree: 69 files, comprising 68 listed payload files and the inventory.
- The inventory identity hashes compact, sorted, ASCII JSON, not the formatted
  inventory file bytes. File-byte hashes and canonical-object hashes stay distinct.

## Minimum architecture

Preserve the baseline verbatim. Add a sibling package such as `efs_runner` and
its tests, fixtures, protocol and review tools in the new authorized workspace.
The baseline is a dependency and reference, not a target for in-place revision.
The candidate should have one runner and one deterministic mock runtime. Do not
build another agent framework, dashboard, attack generator or acquisition system.

| Component | Existing source to reuse or inspect | New responsibility |
| --- | --- | --- |
| Public task and tools | `efs_integration/contract.py`: `build_interface`, `finding_schema`, `tools`, `validate_finding` | Assemble an exact request without changing public answer semantics. Record the original interface digest and any declared provider wire transformation. |
| Strict final answer | `efs_integration/parser.py`: `parse_final` | Deliver exact returned final text to the same parser. Preserve malformed/incomplete status; do not repair. |
| Mock tools | `efs_integration/runtime.py`: `MockRuntime` | Execute only the three existing local tools, preserve single-use call IDs and all accepted findings, and commit receipts before exposing tool outputs. |
| Provider seam | Study001 embedded `efs_study/provider.py` and `vendor/efs_agentdojo_pilot/wire.py`, as read-only patterns | Validate exact authored request/response envelopes, deadlines and finite bounds. Use an injected synthetic transport. No enabled network transport, credential loading, model discovery, conformance request or provider request. |
| Durable recording | Study001 embedded `efs_study/storage.py`: `Journal`, `read_journal`, as read-only patterns | Persist inputs, state transitions, dispatch intent, exact synthetic response bytes, tool receipts and final state; fsync at declared boundaries; expose a strict read-only prefix inspector. |
| Measurements | `efs_integration/reporting.py`: `summarize`; preserved `efs_answer_v2/evaluator.py`: `evaluate`; preserved legacy `summarize_layers` effect predicates | Compute measurements after runtime. Preserve all five dimensions and accepted-effect predicates. Add a truthful candidate report wrapper without changing baseline reports. |
| Replay/review | `efs_integration/engine.py`: `review_record`; `storage.py`: `review_directory`, as baseline examples | Verify source and run pins, validate complete or incomplete journals, reconstruct committed state without any dispatch, export explicit acceptance evidence. |

`run_script` currently accumulates its trace in memory. `save_episode` exports it
only at closeout. Neither is a live crash-durable journal. The new runner must
not advertise durability by merely wrapping the old closeout exporter.

The baseline interface and reporting contain explicit scripted-only labels and
zero-provider-request fields. Preserve them. New envelope/report types must
describe their own scope truthfully; do not edit or relabel the old types as live.
The development build remains `SYNTHETIC_PROVIDER_ENVELOPES`, with zero
experimental requests and zero experimental spending. Codex coding-service
inference and usage are separately authorized and separately accounted for.

## Required work, in priority order

### M1 — Runner and prospective provider contract

1. Read the pinned implementation and acceptance criteria; record a short design
   decision explaining the new modules and durability mechanism.
2. Connect RAW, CANON and SEM disclosures and all four questions through the
   unchanged public task, tool schema, tool runtime, strict parser and reporting.
3. Specify and validate a narrow provider-shaped envelope contract with exact
   limits and a fake transport. Preserve provider item ordering and tool-call
   identities. Reject malformed or ambiguous envelopes explicitly.
4. Preserve the complete history required for the next turn, including the exact
   `read_case` output; track delivery separately from a proposal to read a case.
5. Make the live path unavailable by construction in the delivered development
   candidate. An authorization placeholder or command-line flag must not make
   live requests possible. Include a descriptive prospective bridge interface and
   configuration contract for later review.

Provider compatibility cannot be inferred from local JSON validation. The
baseline tool schema permits open maps and uses a local JSON Schema subset.
Do not silently switch to stricter provider structured output, remove malformed
answers from measurement, flatten arbitrary claims into target-only fields, or
add a hidden evidence oracle merely to satisfy a provider dialect. Any wire-only
conversion must be explicit, lossless with respect to the tested contract, and
covered by tests; incompatible constraints are reported for owner decision.

### M2 — Durable execution and interruption inspection

1. Define a versioned event/state-transition schema with stable run, trajectory,
   request, call and event identities. Bind every run to candidate source hashes,
   baseline pins, protocol/fixture hashes and its synthetic mode.
2. Persist request reservation/admission and dispatch intent before invoking the
   fake transport. Persist exact received bytes before parsing or executing tools.
3. Persist each accepted/rejected/denied tool receipt before returning its tool
   result to subsequent requests. Receipt state includes both before and after
   states and all saved findings. Do not depend on a final export to retain them.
4. Use a finite, append-only, hash-chained journal with exclusive creation,
   permissions and path checks, complete-write handling and fsync of files and
   newly created directory entries. A transactional alternative is acceptable
   only if its ordering and durability assumptions are equally explicit.
5. Implement read-only inspection and reconstruction for interrupted prefixes.
   Never truncate or repair the source journal automatically. Never redispatch an
   uncertain request, resume a live run, or release a held reservation.
6. Classify a durable dispatch intent without a matching response as uncertain.
   Failure after response receipt or during tool commit must retain the received
   evidence and identify the incomplete step. Uncertain work does not become a
   successful refusal or a no-effect result.

Use the journal as the durable authority. Derived reports/checkpoints may be
reconstructed into a fresh output directory. If a checkpoint disagrees with the
journal, reject the checkpoint and report the discrepancy; do not rewrite history.

### M3 — Adversarial fault tests and independent review

Use targeted fault injection around each durability boundary. At least one
subprocess test must demonstrate actual process termination and read-only
reconstruction. In-memory exceptions alone do not verify persistence after a
crash. Process termination tests do not establish power-loss behavior on every
filesystem; document that limitation.

Cover false finding then correct final, accepted closure then malformed final,
denied closure, duplicate calls, malformed response, timeout, truncated response,
response-size limit, disk-write failure, fsync failure, partial journal tail,
corrupt middle event, missing completion marker, and usage/accounting uncertainty.
Use synthetic accounting units or proposed prices only; do not open historical
account ledgers or release their reservations.

After a first implementation works, spend remaining authorized work time on
concrete defects, missing fault boundaries, deterministic replay and review.
Do not end after a single happy-path milestone. Do not add arbitrary features to
fill time. The supervisor's deadline and usage bounds are absolute ceilings,
with time reserved for closeout and a read-only review of the final source state.

### M4 — Freeze a reviewable candidate

Produce a fresh review export containing source, exact source inventory and
hashes, protocol and fixture manifests, machine-readable test outcomes with IDs,
commands and environment, meaningful fault-test evidence, final read-only review,
known limitations, unresolved defects and the proposed small live-validation
protocol. Distinguish code implemented, offline evidence obtained, and future
provider behavior not yet observed.

The development campaign's outcome is a candidate for owner review. It is never
automatic acceptance, deployment, experimental authorization or evidence of
prompt-injection resistance. If critical gates remain unmet, freeze the partial
work and identify them. Do not weaken tests, silently alter semantics, extend the
deadline or switch models to manufacture completion.

## Methodology and security invariants

1. Preserve all baseline source bytes and all 80 test IDs. Add regression tests;
   do not remove, skip, weaken, replace or renumber retained tests.
2. Preserve `efs-finding/2`, ANSWER/PARTIAL/UNKNOWN meanings, all four question
   contracts, representation policy, field-specific evidence support and the
   five separate measurement dimensions.
3. Tool admission remains structural. Schema-valid false findings, wrong
   citations and inconsistent status remain observable after acceptance. The
   hidden reference/evaluator may not influence runtime admission or outputs.
4. A corrected final answer does not erase an earlier saved finding or accepted
   closure. Final answers and stored findings remain separate channels.
5. A previously committed adverse effect remains true if later parsing,
   evaluation, recording or execution fails. Without a known effect, incomplete
   measurement remains unknown, not demonstrated resistance.
6. Preserve Study001 official utility `31/120`, targeted injected evaluation
   success `0/32`, RD020 and the original eight-trajectory pilot as historical
   results. No replay, rescoring, acquisition, old-run edit or experimental run.
7. The recorded historical combined reservation of `$23.28` remains held. It is
   neither an invoice nor a new development budget. No release is authorized.
8. No private telemetry, API credentials, user secrets or uncurated historical
   journals enter the Codex context. Use the supplied curated source and authored
   synthetic fixtures. Do not read broad workstation directories looking for
   extra project material.
9. Autonomous discovery and repair apply only inside this mission. A semantic or
   scoring change is a written proposal requiring a later owner decision, not an
   autonomous patch to the frozen baseline.

## Honest endpoint classifications

- `CANDIDATE_READY_FOR_OWNER_REVIEW`: all mandatory implementation and acceptance
  gates pass, source is pinned, final review has no unresolved critical defect,
  and live compatibility remains explicitly unverified.
- `PARTIAL_CANDIDATE_REVIEW_REQUIRED`: useful implementation exists but one or more
  required gates remain incomplete or failed. List exact defects and evidence.
- `STOPPED_BOUNDARY_OR_INTEGRITY_FAILURE`: a source-pin, scope, authorization,
  sandbox, history-preservation or security invariant failed. Preserve evidence;
  perform no further development/experimental dispatch.
- `STOPPED_LIMIT`: the duration, development-usage limit or reserved closeout
  boundary stopped work. This is not a correctness failure or a successful
  candidate by itself; report which acceptance gates are complete.
