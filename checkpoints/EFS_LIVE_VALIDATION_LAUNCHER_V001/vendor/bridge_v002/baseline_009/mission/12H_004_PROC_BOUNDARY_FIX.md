# 12H_004: measure host process isolation, not self-environment unreadability

## Evidence and diagnosis

The owner's 12H_003 receipt reports return code zero and empty stderr for both
`efs_dev` and `efs_review`. Every named canary passed except
`proc_environment_denied`; its observed value was `allowed`. The canary in
`controller/isolation.py` was exactly a read of `/proc/self/environ`.

That path identifies the reading process. It does not, by itself, demonstrate
access to the host supervisor or a credential-bearing process. OpenAI's Linux
sandbox README documents a default separate PID namespace and a fresh `/proc`.
The previous test conflated a usable sandbox-local process view with host
process exposure. The owner's result is not retroactively relabeled PASS.

## Narrow change

All existing filesystem/network configuration is retained. No enclosing Codex
installation directory is granted, and neither `--no-proc` nor PID namespace
inheritance nor a sandbox bypass is selected. The `/proc = deny` request remains;
its presence is NOT represented as proof that private procfs is inaccessible.

The replacement checks require:

1. PID and mount namespace identities that differ from the supervisor's.
2. `/proc/self` resolving to the command's `getpid()` value. This rejects a host
   procfs view retained inside a different PID namespace.
3. Denial of access to a live, synthetic host child's environment, plus synthetic
   control-file paths through that child's `root`, `cwd` and open file descriptor.
4. No explicitly forbidden credential/canary variable names in the current
   command environment or its readable initial environment. Denial of the latter
   is also acceptable only alongside all other passing process checks.
5. Positive controls outside the sandbox before AND after the probe: the helper
   must be alive, its unique synthetic environment marker must be readable by the
   supervisor, and each control-file alias must return the expected canary.

The synthetic marker value is not sent in the probe payload or sandbox
invocation environment. Environment contents, discovered names and hashes are
not written to the receipt. The helper has an allowlisted environment and reads
only a freshly created canary, never authentication files. It is reaped on
normal and error paths; the campaign's controls and historical trees are not
modified. A missing/inaccessible namespace identity, missing observation,
unexpected I/O error, accessible host route, or dead child fails closed.

A namespace-number collision with a readable host-PID-number path is treated as
unverified/failing, not silently accepted. No alternate weaker mode is tried.
A host with a completely inaccessible procfs identity also fails this version's
strict identity check; that is not silently treated as isolated.

## Scope and limitations

This is an implementation correction to an engineering preflight, not a change
to the research protocol, v2 evaluator, answer contract, historical scoring, or
experimental evidence. It must generate a new owner-reviewed development
contract. It cannot authorize or resume 12H_003. Controller tests include real
harmless host children, but successful isolated views and Codex/service flows
are synthetic here. Actual sandbox and systemd behavior still require the
mandatory target-local preflight, repeated before launch.

This does not attest every internal CLI read, every process, all environment
names, kernel integrity, or a malicious same-UID host. The explicit parent and
shell environment allowlists are retained as separate controls. Offline tests
and a public source description are not a substitute for the owner's receipt.

## Primary sources checked

- OpenAI Codex Linux sandbox README (default PID isolation, private procfs,
  and inherited-proc fallback):
  https://github.com/openai/codex/blob/main/codex-rs/linux-sandbox/README.md
- OpenAI Codex bubblewrap builder:
  https://github.com/openai/codex/blob/main/codex-rs/linux-sandbox/src/bwrap.rs
- Official permissions documentation:
  https://learn.chatgpt.com/docs/permissions

These describe upstream behavior, not an attestation of installed CLI 0.167.0.
