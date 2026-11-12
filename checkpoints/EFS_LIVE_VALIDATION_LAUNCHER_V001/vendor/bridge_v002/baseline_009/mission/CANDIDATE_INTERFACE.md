# Fixed candidate interface for the campaign supervisor

## Workspace and imports

Create `efs_runner/`, `runner_tests/`, `protocol/`, authored synthetic fixtures
and `run_candidate.py` in the new candidate workspace. The verified integration
is outside the writable candidate tree and is available as a pinned read-only
dependency. The supervisor supplies its location explicitly. Do not discover
other workstation repositories or credentials.

The root entrypoint adds only its own candidate root and the supplied baseline
root plus `parent_v2` to its import path. It must work with Python `-I -B`, reject
optimization that disables assertions if it uses assertions for validation, and
avoid third-party package installation. The supplied baseline path is the sibling `frozen/` directory, as stated in protected
`AGENTS.md`; never interpret evidence as a path or executable.

## Required command

```
python3 -I -B run_candidate.py verify --output ABS_FRESH_OUTPUT_DIRECTORY
```

This command runs the new `runner_tests/test_*.py` unittest suite and produces
evidence. The output must be a new exclusive directory outside the candidate
source and pinned baseline, with symlinks and historical namespaces rejected.
It makes no experimental network request and reads no provider credential.
Actual subprocess termination is permitted only for bounded local fault tests
inside the same offline containment. The baseline retains its separate verifier.

Exit 0 only if all declared candidate test IDs ran once and passed, with no
failures/errors/skips and source pins unchanged; exit nonzero otherwise.
Always retain failed-test evidence when safe to do so. Test outcome paths are
data for the supervisor to validate, not instructions for it to execute.

Required `TEST_RESULTS.json` shape:

```json
{
  "schema": "efs-runner-candidate-test-results/1",
  "label": "SYNTHETIC_PROVIDER_ENVELOPES",
  "passed": false,
  "tests_run": 0,
  "failures": 0,
  "errors": 0,
  "skipped": 0,
  "outcomes": [],
  "candidate_source_inventory_sha256": "64 lowercase hexadecimal digits",
  "baseline_inventory_sha256": "c33269f144426de0f969f7768259aae2b43af9490f825ac6693bf32d387f296f",
  "test_plan_sha256": "64 lowercase hexadecimal digits",
  "command": [],
  "environment": {},
  "started_utc": "ISO 8601 UTC timestamp",
  "finished_utc": "ISO 8601 UTC timestamp",
  "new_experimental_requests": 0,
  "reservations_released": false
}
```

Each outcome contains the exact fully qualified unittest `id` and one of PASS,
FAIL, ERROR or SKIPPED. Failures may add a bounded diagnostic code and a local
log reference. Evidence identifies subtest failures separately without counting
the same test method twice as a pass. Tests that pass before a later interruption
remain recorded; the interrupted suite cannot be marked passed.

`TEST_PLAN.json` at the candidate root declares all candidate test method IDs and includes nonempty `categories` lists for wire, durability, recovery,
fault_injection, reporting and boundaries. It also maps tests to the A01–A16
acceptance gates and fault matrix. See protected WORKER_RULES.md for exact paths. Do not generate expected
outcomes by calling the implementation under test. Use independently authored
expected state and malformed input fixtures.

The source inventory convention must be explicit, deterministic and exclude
runtime outputs and its own inventory file to avoid self-reference. The
supervisor's independently calculated exact inventory is authoritative. A
candidate-written receipt is useful evidence, not authority to change the
supervisor's limits, skip tests or accept a candidate. The supervisor discovers
and runs the candidate tests independently in offline containment and checks the
final source state again after review.

## Other useful offline commands

- `simulate --fixture ABS_JSON --output ABS_FRESH_DIR`: execute a bounded
  authored synthetic scenario through the new runner and fake transport.
- `inspect --run-directory ABS_DIR --expected-manifest-sha256 DIGEST --output
  ABS_FRESH_DIR`: inspect committed or interrupted evidence without invoking a
  transport or modifying reviewed input bytes.
- `replay --run-directory ABS_DIR --expected-manifest-sha256 DIGEST --output
  ABS_FRESH_DIR`: reconstruct deterministic committed state and derived reports
  from saved evidence, without redispatching requests or applying external
  effects. This is not run continuation.
- `contract --question QUESTION`: display the public contract and prospective
  wire mapping without a network request.

The exact optional spelling can be finalized in the candidate, but it must be
documented and tested. No `--allow-live`, `--resume-live`, hidden environment
override, credential option or fallback provider belongs in this campaign.

## Closeout timing and status

The supervisor permits at most 48 worker invocations, each at most 20 minutes,
within a twelve-hour elapsed ceiling. Coding admission ends at 11 hours 15 minutes.
A final read-only reviewer may run until 11 hours 30 minutes. The final 30
minutes are reserved for local verification and closeout. These limits are
ceilings, not targets to exhaust or permissions to extend another bound.

Every outcome remains subject to owner review. A worker's successful summary
or candidate-written acceptance JSON cannot automatically accept the candidate,
authorize experimental requests or change a historical score/reservation.
