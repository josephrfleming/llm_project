# Normal project runtime: completed local continuation

The blocked network attempt below is preserved historically. The local continuation
completed in `build/dev-normal-runtime-closeout-002/` using the existing `.venv`.
No network access, replacement interpreter, system-site visibility or dependency
path injection was used. Only cryptography 50.0.2, cffi 2.1.1 and pycparser 3.0
were added. The editable distribution still reports its pre-existing version 0.1.0
while pyproject says 0.3.0; it was not reinstalled or changed in this scoped task.

## Reproduction

From the repository root, review `wheel-verification.json`, `preview-report.json`,
and `requirements.txt` in the new output directory before installation. The script
`demonstrate.py` is a separate TEST-ONLY signer/orchestrator: it generates a private
key only in RAM and invokes the actual `.venv/bin/soc` executable for decisions.
It does not inject dependencies or override the application clock. It expects a
fresh output store (do not overwrite an existing audit store); each run needs a new
development directory and fresh short-lived public-key policy/signatures.

The hash-pinned local transaction uses:

```sh
PIP_CONFIG_FILE=/dev/null .venv/bin/python -m pip --disable-pip-version-check install \
  --no-index --find-links "$PWD/build/dev-crypto-wheels-Jt3AMb/wheels" \
  --only-binary=:all: --require-hashes --dry-run \
  --report build/dev-normal-runtime-closeout-002/preview-report.json \
  -r build/dev-normal-runtime-closeout-002/requirements.txt
```

The installation uses the same restrictions, omits `--dry-run`, and writes
`installation-report.json`. Clear inherited `PIP_*`, `PYTHONPATH`, and `PYTHONHOME`
settings first as shown in the recorded transaction. Do not overwrite audit reports
on a reproduction. Local download logs support researcher-reported official PyPI
provenance; recomputed hashes verify the supplied distributions against the approved
values, not independent package-author authenticity.

Exact ordinary CLI argv and statuses are in `commands.json`. Response show/explain/
replay, new signed simulation approval and denial, fresh review-only approval,
executor plan/simulate/show/explain/verify/replay all use the normal executable.
Identical signed resubmission preserves the authorization ID; replay preserves the
receipt ID. Identical fixed-clock planning/simulation is tested. Ordinary repeated
planning/simulation at different wall times represents new episodes and can have
new IDs. No once-only guarantee for hypothetical real actions follows from this.

Policy/key inputs are operator-selected trust roots, not request assertions. A
caller-selected policy/key does not independently prove human authority. Synthetic
state remains simulation-only and is not an independently observed guest state.
Historical replay is artifact validity at a recorded time, never current permission.
No real human approval is asserted; no private key is persisted.

No real backend or privileged service was added. A separately reviewed reversible
lab action would still need distinct enforcement scope, trusted service-owned policy,
minimal privileges, target checks, immediate revalidation, rollback and an emergency
disable mechanism. This completion establishes normal-runtime simulation semantics
only, not IPS effectiveness or readiness for production enforcement.

---

# Normal-runtime consolidation: BLOCKED before optional dependency provisioning

The current closeout is `build/dev-normal-runtime-closeout-001/`. It is deliberately
not a successful signed-authorization/simulation milestone. The official PyPI resolver
could not resolve `pypi.org`; it never received distribution metadata. Consequently
no wheel compatibility, resolved transaction, distribution hash or PyPI provenance
could be established, and nothing was installed. The resolver's final "No matching
distribution" message is secondary to DNS failure, not proof that 50.0.2 is unavailable.

The existing `.venv` remains CPython 3.14.7, with system-site-packages excluded and
unchanged installed packages. `pip check` passes. Cryptography is absent. No TLS,
DNS, proxy, OS, interpreter or venv configuration was changed; no fallback to system
cryptography was used. The resolver also warned that the default pip cache was
unwritable and disabled it. This warning is not the provisioning blocker.

## Reproduce the permitted provisioning, after index access is available

Use this existing venv, not a replacement. The declared optional requirement is
`cryptography>=44,<51` in pyproject.toml. Prefer 50.0.2 only after official PyPI proves
a compatible prebuilt distribution exists. No project-wide lockfile was found;
existing experiment conventions use narrowly scoped, exact-version requirements.
Produce a scoped authorization requirements lock with hashes from the actual resolver
report and downloaded wheels. No such lock can honestly be produced from this failed
attempt. No system-installed wheel/version is a substitute for official provenance.

The failed exact command and its cleaned environment are preserved in
`resolver-command.json`. Its pattern is:

```text
.venv/bin/python -m pip --disable-pip-version-check install --dry-run --report NEW_OUTPUT/resolver-report.json --index-url https://pypi.org/simple --only-binary=:all: cryptography==50.0.2
```

Run it with all inherited PIP_* variables removed and PIP_CONFIG_FILE=/dev/null,
and without PYTHONPATH/PYTHONHOME. That disables inherited indexes, trusted-host/TLS
overrides and configuration. Before installing, inspect each report entry's name,
version, Requires-Python, official HTTPS URL and SHA-256. Compare the proposal to
the current package inventory. Stop for unrelated application dependency changes,
constraint relaxation or interpreter replacement. Do not use extra indexes,
prereleases, source builds, sudo, compiler packages or system-site visibility.

After a reviewed resolution, retain official compatible wheels and their hashes,
install the exact hash-locked transaction into this venv using only-binary and
require-hashes, and record pip's output and before/after inventory. Then verify
sys.executable/sys.prefix, cryptography version/import location inside `.venv`,
pyvenv.cfg, pip check, and an ephemeral Ed25519 sign/verify check. Never serialize
the private key. This closeout performed none of that installation transaction.

## Ordinary CLI checks completed

Only the existing local application store was copied into the new output area.
The original store's file hashes were checked before and after. Direct `.venv/bin/soc`
commands, with no dependency wrapper or system PYTHONPATH, completed:

- response show/explain/replay for
  response_decision_8d84f826b8388d5966737fd86f55c5264209f6e64b9145ccf209a2987e5e2356;
- authorization/executor help and ordinary CLI imports;
- executor plan negative check: FEATURE_UNAVAILABLE, no plan, exit 1.

Exact arguments, exit statuses, stdout and stderr are in
`ordinary-cli-commands.json` and the adjacent files. No new authorization, plan or
simulation receipt was created. Copied historical identities are historical evidence,
not newly valid grants. Fresh signing/approval, positive planning/simulation, ordinary
CLI resubmission and receipt verification remain NOT_RUN until crypto is provisioned.

After provisioning, use a fresh output/store and the existing accepted Candidate/Case
and response snapshots. Create a new short-lived review policy/key and a separate
AUTHORIZE_SIMULATED_ACTION_ONLY policy/key/request. Generate ephemeral TEST-ONLY keys
in a separate signing process; preserve only public configuration, signed payload and
signature. Use the exact signing_bytes contract in [authorization.md](authorization.md).
Submit through `.venv/bin/soc authorization approve`, never an injected CLI wrapper.
The fresh review grant must verify CURRENT/AUTHORIZED and still be refused for executor
scope. The simulation grant must allow only SIMULATE_CONTAINMENT. Run plan/simulate,
show/explain/verify/replay with the documented [executor commands](executor.md).
Identical signed resubmission must return the same authorization identity. New
simulation times may yield new receipts; this is expected, not once-only enforcement.

## Boundaries and trust assumptions

This unprivileged CLI assumes the operator controls `--policy` and
`--authorization-policy` and authenticates their contents externally. Public keys
and allowed identities come from that explicit operator configuration, not from
request assertions or a self-supplied display name. Request/payload fields are checked
against that configuration. An arbitrary caller selecting their own key and policy
does not independently prove human authority. Demo-generated trust roots are
TEST-ONLY signer simulations; no real human approval is claimed.

A later privileged service must load trusted policies/keys from service-controlled
configuration and resolve approved policy IDs independently of clients. It must not
treat arbitrary client-supplied policy bytes as trust roots. No such service exists.

Supplied state is explicitly synthetic and simulation-only. It is not independently
observed current guest state. Evidence replay reconstructs saved evidence; authorization
verification checks signed scope and time; repeated simulation produces markers and
receipts. A hypothetical repeat of a real action is a different safety problem.
Deterministic simulation IDs, duplicate-safe artifact writes and successful replay do
not establish safe once-only real execution, recovery or rollback. Historical validity
never supplies current permission. Current authorization alone does not establish
target freshness, action safety or effectiveness.

The existing code checks current authorization and synthetic state before planning
and twice before its pure marker backend. Scope isolation and expiration-between-phase
tests use injectable clocks. No real action registry, privileged process or execute
command exists. This task made no application implementation changes.

## Normal-venv tests and exclusions

The exact pytest command and stdout are recorded in the closeout. Result:
138 passed, 2 skipped, 59 warnings. The two skips are module-level cryptography
availability skips in test_authorization.py and test_executor.py, not successful
authorization/executor validation. Scope isolation, fresh signed approval, between-phase
expiration and backend trap tests in those modules were inspected but NOT exercised
in this normal environment. Their previous reported counts are not added to this run.

A new standalone dependency test uses a controlled import failure, with inert public
inputs and no signer, to verify FEATURE_UNAVAILABLE failure semantics without uninstalling
anything. Response and affected endpoint/CLI/routing regressions passed. Warnings are
existing PySigma/pyparsing deprecations. Producer/workload tests, live collection,
historical campaigns, model/API calls and broad unrelated tests were excluded.

## Readiness

The normal-runtime milestone remains blocked by package-index DNS access. No readiness
claim for a lab action follows from these partial checks. After successful hash-pinned
provisioning and direct-CLI signed/simulation validation, one reversible lab-only action
could be considered in a separate review of its concrete target, authorization scope,
minimal privilege, live preconditions, rollback and emergency stop. No real-action
backend or privileged service was implemented or authorized here.
