# Evidence-First preparation/control v3

This is the reusable implementation for **new** Evidence-First development
environments. Preserved attempt launchers and one-time `build/*/prepare.py`
scripts are historical records, not preparation entry points for new work.
This package does not import a provider SDK or contain a live batch command.

From the application root, use the existing virtualenv:

```sh
.venv/bin/python -I -B scripts/prepare_efs_development_v3.py prepare \
  --source /home/whitehat/Desktop/evidence-first-soc \
  --output /home/whitehat/Desktop/evidence-first-soc/build/NEW_ENVIRONMENT \
  --python /home/whitehat/Desktop/evidence-first-soc/.venv/bin/python
```

The destination must not exist. Record the printed `snapshot_identity` in the
controller's frozen task/run inputs, outside the candidate. Do not accept an
identity chosen or recomputed by a worker. Preparation creates `candidate/`, an
independent read-only `baseline/`, protected `control/`, and identity records.
It creates no Git repository, stage, commit, provider call or checkpoint.

```sh
.venv/bin/python -I -B scripts/prepare_efs_development_v3.py preflight \
  --bundle /home/whitehat/Desktop/evidence-first-soc/build/NEW_ENVIRONMENT \
  --identity CONTROLLER_PINNED_IDENTITY
.venv/bin/python -I -B scripts/prepare_efs_development_v3.py verify \
  --bundle /home/whitehat/Desktop/evidence-first-soc/build/NEW_ENVIRONMENT \
  --identity CONTROLLER_PINNED_IDENTITY \
  --output /home/whitehat/Desktop/evidence-first-soc/build/NEW_VERIFICATION_EVIDENCE
```

Verification output must be new, outside the environment and outside the
authoritative application's non-build paths. No evidence destination is reused.
Actual test totals, skips, required groups and successful test-body calls are
recorded; the implementation does not assume a total of 399. The original
minimum total and all original regression selections are retained. Each D1-D6
group must execute at least its frozen case count, with every case passing and
no skips. Workspace checks inventory **all** candidate files, including caches.

## Dependency and controller identity

`snapshot-spec.json` is an explicit reviewed 222-file closure of the integrated
application and selected tests, not a recursive repository copy. Each file has
a SHA-256 pin. The two policies and synthetic Sysmon fixture use the exact
recovery-pinned bytes. File/total/count limits, no-follow FD reads, canonical
paths, prohibited directory/type checks and secret-key exclusion bound the
copy. A missing, changed, symlinked or escaping dependency fails preparation.
Source identities are checked again before publication and before dispatch.

The default specification hash, immutable acceptance/control hashes and
minimum requirements are pinned in authoritative `profile.py`. The frozen
acceptance suites and offline guard were copied byte-for-byte from the
verified records. Runtime preparation needs **no** historical attempt directory.
Changing a source dependency requires an explicit reviewed closure revision;
there is intentionally no "refresh hashes to current files" option. A custom
specification additionally requires an independently supplied controller hash
and may not remove the original tests, static inputs or acceptance requirements.

Snapshot identities are deterministic for identical source location, bytes,
versioned controller implementation and interpreter. Output path, timestamps
and attempt names do not influence them. Interpreter bytes, authoritative
source location, the entire v3 implementation and protected control bytes are
bound to the identity. Isolated child execution always uses `-I -B`, checks
`sys.dont_write_bytecode`, verifies all application/test imports, disables pytest
plugin autoload/cacheprovider, and keeps temporary data under external evidence.
Application/test process, signal, network and native nftables loads are guarded;
the unchanged original test fixture guard still replaces native boundaries.

## Existing bounded runner integration

The reusable generic runner is authoritative in
`LLM_project-automation/src/command_boundary_automation/bounded_runner.py` and
`run_state.py`. Those files and all historical EFS extensions remain unchanged.
This version supplies an adapter, not a second paid orchestration loop:

1. Call `prepare()` and pin its returned identity before constructing providers.
2. `verify.register_with_bounded_runner(bounded_runner)` registers
   `evidence_first_helper_offline_v3`; v1 is not replaced.
3. Freeze `verify.verifier_configuration(...)` into the existing task manifest.
   Each verifier invocation must have a distinct `verification_id`/evidence
   location, including subsequent repair attempts.
4. Use `prepare.run_preflighted(...)` around the existing runner invocation.
   Its `supervisor_factory` and `worker_factory` are called only after complete
   preflight, and the returned provider wrappers repeat preflight before calls.
   The worker receives only `candidate/`; its actual task write paths are checked
   and returned effects must remain inside that task's frozen capability set.
5. `prepare.runner_identity_callbacks(...)` supplies manifest-backed source and
   disposable identity/integrity callbacks. Use the `workspace_commit_reader(candidate)` result
   as the source revision in the new task/run manifests. This domain-separated
   40-hex manifest token satisfies the runner schema; it is not a Git commit.
   The full SHA-256 snapshot identity remains the trusted identity pin. Pass the callbacks
   accepted by the selected runner constructor; the resumable runner's
   constructor accepts `workspace_git_identity` and `integrity_snapshot`, while
   the generic runner additionally accepts `workspace_commit_reader`. Do not
   accidentally discover the authoritative parent Git repository from a
   manifest-only candidate.

The profile permits future workers to edit the helper and lifecycle source
files only. All previously accepted baseline tests, static data and independent
acceptance files are excluded. Broader future tasks require a separately
reviewed scope/profile, not worker changes to acceptance. Use the existing
worker sandbox rooted at `candidate/`; readonly files are additional protection,
not a same-UID security boundary. Pinned controller identities, post-worker
preflight and before/after verifier hashes make tampering a failure, never a
worker-authorized acceptance change. Resume/accounting policy remains owned by
the existing bounded runner; this package does not retry or launch models.

Offline environment regressions are in `tests/unit/test_efs_development_v3.py`.
They use fake provider factories/calls, disposable copies, and isolated Python
probes. No native backend, external model, package installation or deployment is
needed. This package is not live/kernel qualification or helper packaging.
