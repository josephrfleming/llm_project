# Reviewed campaign design and limits

This document describes the delivered controller. The future experimental runner
is the campaign's implementation target, not an already implemented deliverable.

## Three boundaries

The protected `frozen/` tree contains the exact verified integration. Its public
contract, evaluator, runtime admission rules and 80 tests are prospective
dependencies, with no retroactive score changes. The new `candidate/` tree holds
new runner code, tests and explanations. The supervisor's separate `control/`
tree holds grants, accounting, deadlines, source checkpoints and captured
verification evidence. Coding commands cannot read or write that control tree.

The new `mission/` and `references/` directories contain only curated material.
Historical provider, storage and wire modules are supplied as inert text, with
extraction hashes. No historical executable or original run path is needed by
the campaign. No private telemetry is included in the seed.

## Development service and experimental transport

The CLI's own authorized development inference uses existing ChatGPT
authentication. The copied campaign auth file remains outside command-readable
roots and is excluded from every review export. The parent passes an environment
allowlist; command shells receive no provider API keys or authentication path.
The original credential file is not edited. No API billing fallback is allowed.

Command networking is disabled. Alternate tool surfaces, including apps,
browser/computer tools, plugin discovery, skill discovery and nested agents are
disabled and checked against the installed CLI. An explicit permission profile
allows only minimal runtime files, curated read-only inputs, the candidate and a
dedicated scratch directory. Review commands can read the candidate but write
only to scratch. Representative local canaries must pass on tachy0n.

These controls use the CLI and kernel as trusted components. They do not claim
independent proof about every internal client read or a malicious host. Existing
external administrative configuration or discovered user skill/instruction roots
cause a review blocker; the controller does not bypass them.

## Boundaries that the supervisor enforces

A single-use owner grant binds source/package identities, a fresh run directory,
the exact installed CLI entrypoint/version, model, reasoning, interpreter,
authentication mode and limits. Preparing the contract is not a grant. Grant
consumption is written exclusively and fsynced before service submission.

Each worker admission is fsynced before process creation. Missing or malformed
usage remains unresolved and prevents another worker. Reported cached input and
reasoning are subsets, not extra tokens added twice. The controller does not
convert these totals into an invoice. A reported-token threshold governs the
next admission; the active slice can exceed it before a report arrives.

The systemd user service contains the supervisor and all children. Its hard
runtime setting and shutdown grace fit inside the twelve-hour operating envelope.
The supervisor also uses CLOCK_BOOTTIME, which includes system suspend, and a
fixed recorded start time. It never resets the start on interruption. Child
processes in the exact service cgroup are removed with process-identity checks
before source verification, including descendants that create new sessions.

There is no automatic campaign resumption. An inactive interrupted run can be
inspected and exported; its consumed grant and uncertain usage remain intact.
A new development campaign would be another owner decision. This conservative
controller recovery policy is separate from the future runner's own read-only
interrupted-prefix reconstruction work.

## Acceptance evidence

Workers produce implementation and tests. The supervisor runs the frozen
verifier and a separate test-discovery recorder, then exercises the candidate
verification CLI. Each stage's evidence is copied into protected control storage
before the next candidate process runs. Exact test identities, source hashes,
errors/skips and CLI receipts must agree.

An independent Codex thread reviews the candidate in a read-only profile. That
thread is another development worker and consumes the same bounds. A positive
closeout requires tests and all A01–A16 review findings to bind to the exact final
tree. Any source change invalidates the earlier passing verification. The
controller still labels every outcome owner-review-required, never accepted or
deployed.

The final ZIP includes captured test evidence, source hashes and source, reviewer
findings, usage and uncertainty, and a stop reason. Raw development prompts,
stdout/stderr streams and credentials stay out of that shareable packet.

## Current official interface references

The CLI interfaces were checked locally and against these official pages. The
target preflight checks the installed binary; documentation is not proof of
local behavior or account availability.

- [Non-interactive mode](https://learn.chatgpt.com/docs/non-interactive-mode):
  JSONL events, completed-turn usage and structured final output.
- [Permissions](https://learn.chatgpt.com/docs/permissions): named filesystem
  and network profiles and the platform sandbox.
- [Configuration reference](https://learn.chatgpt.com/docs/config-file/config-reference):
  explicit profiles, environment policy, authentication and feature controls.

The review does not rely on a guessed maximum-output-token CLI flag. No exact
coding-service dollar cap or current subscription-credit conversion is claimed.


## Revision 12H_004: process-boundary measurement

Read 12H_004_PROC_BOUNDARY_FIX.md. The old `/proc/self/environ` unreadability
assertion is superseded; no filesystem or network access grants are expanded.
The process witness has no real credentials. Namespace identity, local procfs
PID consistency, no forbidden command environment names, live before/after host
positive controls, and denial of the synthetic host process's environ/root/cwd/fd
paths are now required. The requested `/proc` denial alone is not claimed to
mask a subsequently mounted private procfs. The receipt schema is
`efs-isolation-probe/2`. Failures include bounded status/check labels in the
prepare output; raw environment values are never emitted.


## Revision 12H_006: test the real execution route

Read 12H_006_EXECUTION_HOST_FIX.md. code_mode_host is now required enabled, not
part of the denylist. All other previously excluded surfaces and named access
profiles remain unchanged. The installed helper and selecting package metadata
are hashed in the contract and checked again. The first two admitted workers
exercise the real model-mediated command path under both profiles; each <=5m,
counted within the same 48 admissions and twelve hours. Success continues directly
into implementation. Failure stops with its usage retained or unresolved.

Shareable review packets now include redacted worker summaries, event counts,
known error labels, raw-stream hashes (not raw streams), execution-gate receipts,
and the unchanged pinned config. Reference excerpts are included with source.
This is not universal secret filtering or proof of every internal client action.
