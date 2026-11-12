# 008: allowed-operation gates and interactive owner-reviewed start

## Evidence motivating the change
The supplied 007 review packet records a successful development-profile gate and
a missing reviewer receipt. The reviewer's report specifically attributes refusal
to attempts to access denied control, codex-home and host-process paths. The 007
code confirms those negative-access attempts. Raw streams were not exported; no
claim is made that every possible additional defect has been ruled out.

## Implementation
`controller/tool_gate.py` now has a strict allowlisted payload and path layout.
Its only writes are the disposable candidate canary for the development profile,
and the scratch canary/receipt for either profile. The review branch never
attempts a workspace write. It reads permitted synthetic inputs plus existing
frozen/mission files, records their hashes, binds the payload and helper source,
and uses unique challenge material. The supervisor validates exact effects,
unchanged immutable inputs, receipt fields and candidate/source inventory after
cleaning up disposable witnesses. A refused operation, missing receipt, stale
challenge, wrong schema/profile/source binding, unexpected effect or unknown
usage stops. The same budgets and single-use authorization remain enforced.

`controller/isolation.py` and `proc_boundary.py` remain byte-identical. These
supervisor-invoked deterministic probes test denied operations during preparation
and pre-admission. They are not delegated to the policy-constrained model.
Permission profiles, network restrictions, feature flags and protected paths are
unchanged. No escalation or approval bypass was added. Official permissions
reference: https://learn.chatgpt.com/docs/permissions (consulted 2026-11-11).
The locally pinned version remains the compatibility authority; no CLI upgrade.

## Coverage distinction
A permitted-operation model receipt no longer measures denied-path behavior
inside the model's command invocation. It measures ability to perform permitted
I/O. The separately recorded deterministic isolation check is required and bound
to the same contract/config. Neither receipt is independent hostile-host or
adversarial-model attestation. Do not conflate them with a research-defense result.

## Owner workflow
`START_REVIEWED.sh` invokes `owner_session.py` in isolated Python mode. It runs
normal preparation, validates the printed contract hash, displays the generated
contract, and waits for an exact interactive owner approval. Only then does it
call the original authorize command and launch once. Cancellation does not issue
a grant. It displays status even when launch fails. It does not automatically
retry, resume, or reuse grants. Existing manual commands remain available.

## Tests
New tests use real local harmless I/O and subprocesses for both allowed profiles,
assert review writes are confined to scratch, reject duplicate commands, stale
receipts, changed inputs, malformed payloads, symlinks and out-of-scope receipt
paths. Existing gate flow tests were updated to the new coverage, not labeled as
negative-boundary tests. Deterministic isolation tests remain unchanged. Integrated
supervisor tests demonstrate both gates -> implementation -> read-only review
with simulated external Codex/service boundaries and original usage limits.
The interactive wrapper is tested for explicit approval, cancellation, refusal
of noninteractive input, authorization failure, launch failure, status and no retry.
