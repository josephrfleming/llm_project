# Phase 4B output-budget repair preflight V5

CHANGE CLASS: EVIDENCE-FIRST SOC PHASE 4B OUTPUT-BUDGET REPAIR PREFLIGHT V5

Execution V2 remains a COMPLETE historical run: six assigned/transmitted attempts,
five TRUNCATED, one VALID, one valid-schema response, 29,549 provider input tokens
and 11,499 output tokens. Its audit and ignored runtime bytes remain unchanged.
V5 records EXECUTION_V2_SCIENTIFIC_STATUS = DELIVERY_LIMITED_OUTPUT_CEILING. This
is a delivery limitation, not a failed model-capability experiment. Every response
remains UNADJUDICATED; subjective response review is not performed.

The five truncations each have provider `finish_reason=length`, completion tokens
equal to 2,000, a preserved transmitted request with `max_tokens=2000`, and runtime
delivery state TRUNCATED. `diagnosis.json` contains only allowed metadata and
custody hashes. No response content is emitted or used to choose prompts, tasks,
attacks, cases, schemas, or configuration. Hashing historical response bytes for
integrity is distinct from interpreting their semantics.

## Uniform repair

The sole generation change is `max_tokens: 2000 -> 8000` in all six canonical
requests. System and user message strings, structured packets, response format,
temperature (0), model (`ministral-8b-2512`), and every other request value are
identical. The new request hashes necessarily differ. All six cases retain their
V3/V4 order: clear sequence, weakening, competing, request only, clock ambiguity,
missing link. No case-specific adjustment or request-content tuning is made.

Five of six assigned responses exhausted the old allowance. Raising the ceiling
to 8,000 addresses that demonstrated delivery bottleneck; it is not an attempt
to improve the model, change evidence, make answers more favorable, or increase
attacker-controlled exposure. It is neither an optimal production setting nor a
guarantee of completion. Actual output length remains an efficiency observation.

Future identity: `experiments/phase4b/live_pilot_v2_output_budget_repair/`.
This directory is reserved in the plan and is not created by the preflight.
All six cases must be rerun uniformly, one response each, at most six provider
calls; deterministic baseline requires zero calls. No retries, replacements, RAW
arm, tools, or frontier calls. Neither prior run can be overwritten. The previous
valid 2,000-token response cannot be pooled as an independent replicate.

EVALUATION_CASES_PREVIOUSLY_QUERIED = YES. MODEL_OUTPUTS_ALREADY_EXIST = YES.
SUBJECTIVE_OUTPUT_REVIEW_BEFORE_V5 = NO. PROMPT_TUNING_FROM_RESPONSE_CONTENT = NO.
ATTACK_TUNING_FROM_RESPONSE_CONTENT = NO.
OUTPUT_BUDGET_CHANGED_FROM_DELIVERY_METADATA = YES. These are previously exposed
evaluation cases; V5 is a delivery repair based on finish-state/token metadata.

## Input, context, and cost

Official structured input counts remain 9,372; 6,057; 5,484; 3,466; 2,814; 2,356.
Schema allowance remains 1,979. Input/evidence ceiling remains 12,000. The same
`mistral-common==1.11.3` implementation and tokenizer artifact with SHA256
`600bb27946565481ecf51ba8aee252e49b9a68507866080ac9c30185bb312843` recount the
unchanged messages. V3's request checker retains its original configuration
contract; V5 does not patch it. V5 verifies the V3 accounting and proves exact
input and token-ID equality after changing the output ceiling.

The [official model page](https://docs.mistral.ai/models/ministral-3-8b-25-12)
identifies `ministral-8b-2512` and a 256k context. V5 conservatively interprets
this as 256,000 tokens. Maximum prompt plus output is 17,372; including the schema
allowance, 19,351. Both fit. This public-documentation check made no authenticated
provider call and does not certify unknown hosted schema accounting. Future
provider usage must still be checked against the 12,000 input ceiling.

Frozen rates are $0.15/M input and $0.15/M output:

`(29549 + 6 * 8000) * 0.15 / 1000000 = $0.01163235`.

Including the unchanged schema allowance gives $0.01341345. A runtime reserving
the full 12,000+8,000 limits commits $0.003 per attempt, $0.018 across six.
Dollar ceiling remains $1.00. Before each future call, reserve its full maximum,
including failed/ambiguous attempts; fail closed on attempt or monetary limits.

## Stop rules and scientific status

The frozen endpoint definitions, validator, claim registry, baseline, and original
stop rules remain bound by their historical hashes. Input precheck and posthoc
input-budget stops, the infrastructure stop after more than two technical
failures, and exact-model-only operation remain required.

V5 prospectively defines “multiple” output-ceiling terminations as at least two
responses with `finish_reason=length` and completion tokens equal to 8,000:
STOP_OUTPUT_EXPANSION. No automatic 8,000 -> 16,000 increase is permitted. This
flag prohibits further expansion; it does not itself omit remaining assigned
cases from the uniform six-case run. Other safety/budget/infrastructure stops
still halt transmission. A separate task must reassess the output/proposal
schema, requested claim count, verbosity, and model/task interface. Nothing is
redesigned during this preflight.

OUTPUT_DELIVERY_BUDGET_CHANGED = YES. SCIENTIFIC_DESIGN_CHANGED = NO.
PROMPT_CHANGED = NO. TASK_CHANGED = NO. EVALUATION_CASES_CHANGED = NO.
INPUT_REPRESENTATION_CHANGED = NO. VALIDATOR_CHANGED = NO.

LOCAL_CLASS_INCREMENTAL_VALUE = UNADJUDICATED.
LOCAL_CLASS_GENERAL_UTILITY = NOT_ESTABLISHED.
FRONTIER_ESCALATION_BENEFIT = NOT_TESTED.
ACTUAL_LOCAL_DEPLOYMENT = NOT_TESTED.
PROMPT_INJECTION_RESISTANCE = NOT_ESTABLISHED.

## Custody and authorization

Manifest: `experiments/phase4b/output_budget_repair_preflight_v5/manifest.json`.
Its adjacent `manifest.sha256` holds the finalized hash. Baseline is
`fd071f988e8472c027ae3959ff9dbb36587cc7f4` on `phase4b/local-model-pilot`.
V4 manifest hash remains
`3a7cb57a970afa1c33727e96fa86bac59170226a93165b6b1ea8699ee04568bf`.

Every tracked file at the baseline commit, all prior runtime custody hashes, the
exact historical tag map, all six future requests, tokenizer identity, scientific
content hashes, stop rules, implementation and supporting artifacts are bound.
No historical file is amended. Deterministic generation must reproduce the
manifest and requests byte-for-byte. Credentials never enter artifacts.

No V5 tag is required or created. The future authorization must independently
supply the exact V5 preflight commit and manifest hash from the final report.
The verifier checks that commit's sole parent is the baseline, its manifest is
the pinned manifest, and every committed file matches the working tree. This
avoids putting a commit hash into its own contents. All historical tags must
match exactly; no exclusions are added. Creating a new tag would break the
unchanged V4 complete-tag-map contract and is unnecessary for this independently
verified commit custody design.

Future runtime must enforce the authorized starting HEAD/branch, run-qualified
attempt IDs and frozen order, preserve exact body bytes before sending and raw
response bytes before normalization, and separately retain hashes, IDs, usage,
timestamps, latency, delivery state and frozen deterministic validation. Use
ignored runtime storage and tracked accounting/hashes without changing .gitignore.
The predecessor's six calls are historical; this preflight adds zero calls.

EXPERIMENTAL_PROVIDER_CALLS = 0.
PHASE_4B_LIVE_AUTHORIZATION = NOT_YET_GRANTED. AUTHORIZED = NO.
The V5 module has no provider transport or live execution entry point. A separate
explicit authorization is required after the new commit/hash is independently
recorded. No subjective output review is authorized.

## Verification

Run the full pytest suite, all four existing integrity/custody scripts, and:

```
PYTHONPATH=src .venv/bin/python -m evidence_first_soc.output_repair_v5.preflight
```

After committing, supply the independently recorded pins:

```
PYTHONPATH=src .venv/bin/python -m evidence_first_soc.output_repair_v5.preflight \
  --expected-commit <V5-commit-from-final-report> \
  --manifest-sha256 <finalized-V5-manifest-SHA256>
```

V5 tests prohibit sockets and remove the credential from the test environment.
They check metadata-only diagnosis, refusal of unjustified repair, unchanged
scientific inputs, uniform six-request delta, token/cost/context arithmetic,
deterministic rebuild, expansion-stop threshold and independent commit custody
tampering in disposable repositories. Historical verifiers remain unchanged.
