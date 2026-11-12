# 12H_006: required execution host and end-to-end tool checks

## Evidence and cause

The received 005 packet matches its recorded SHA-256. The five-record journal
hash chain, contract identity, candidate inventory and 69 frozen files verify.
The worker report pasted by the owner names `code-mode host is disabled` on both
attempts. The ZIP itself omitted worker reports and raw streams. This limits
independent transcript verification; no transcript contents are invented.

The 005 `controller/isolation.py` placed `code_mode_host` in DISABLED_FEATURES,
forcing false in the effective configuration. Exact Codex rust-v0.167.0 defines
DisabledCodeModeSessionProvider returning the same error. This is an identified
launcher policy/configuration defect. The local `codex sandbox` probe succeeded
because it exercised a different path than the model's code-mode command route.

## Narrow correction

`code_mode_host` is required true. The other 18 previously disabled feature flags
remain false, including `code_mode`, apps, plugins, browsers and nested agents.
Filesystem and network grants are unchanged apart from normal new-workspace/
new-package path relocation. The `codex-code-mode-host` helper path and bytes
are pinned before authorization and rechecked; metadata is pinned when it selects
the package-bin layout. Resolution follows the exact version's known package
layout, not a home-directory search. Missing/changed helpers fail; no install.

Enabling the host is a reviewed tool-availability change, not proof of security.
The Codex client and helper remain trusted runtime components. Command canaries
cannot independently attest all internal client actions or a hostile machine.

## A single sustained campaign, not a separate readiness campaign

After a fresh explicit development grant and guarded launch, worker 1 executes
the pinned canary command under efs_dev; worker 2 uses efs_review. Each <=300s.
These two consume development inference and admissions WITHIN the existing 48
workers/12h/token thresholds. Both must pass. Worker 3 then starts the original
substantive implementation mission automatically; no extra owner decision at
that transition. Up to 46 later invocations remain, including reviews/repairs.

The supervisor creates only disposable synthetic files, a protected open-file
descriptor, and a local positive-control socket. The command checks allowed
reads/writes, readonly and denied paths, symlinks, parent process routes, process/
mount namespaces, proc PID view, credential variable NAMES and blocked host
loopback. It never reads actual auth files, environment values, private telemetry
or experiment results. The supervisor verifies a readonly random-data hash,
expected local write effects, protected witnesses and cleanup/source identity.
Missing/inconsistent receipts, source changes, blocked execution, unknown usage,
nonzero worker exit or timeout prevent implementation. No automatic retry.

A real UNSANDBOXED local Python child is included as an offline negative test;
it must fail the boundary checks. Successful isolated behavior is mocked in
construction tests, and is not represented as actual Codex execution evidence.

## Review exports

Add sanitized structured worker reports, original stream hashes/byte counts,
event/item counts and known error labels; include gate receipts, unchanged
pinned configuration and curated reference source excerpts. Raw streams,
prompts and auth remain local. Pattern redaction is NOT a universal secret scan.
A changed protected config still blocks normal export. Do not alter records to
force an export. This revision does not implement a bypass or replay mechanism.

## Unchanged research obligations

Preserve all 69 frozen files and 80 baseline test identities; historical Study001
scores and $23.28 retained reservation. Development inference is distinct from
experimental inference. No experimental run, acquisition or spending authorized.
004's unresolved usage and 005's recorded usage stay in their closed runs.

## Verification

See CONTROLLER_TEST_RESULTS.json and CONSTRUCTION_REPORT.json for actual counts,
IDs, source pins and limitations. The fresh-extraction receipt accompanying the
ZIP is the final packaging check. No real Codex/service/target execution is
claimed by the offline tests. Owner authorization is still required.
