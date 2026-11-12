# 12H_003 narrowly-scoped Codex executable fix

Owner-local 12H_002 prepare reported `SANDBOX_PROBE_FAILED` for both efs_dev and efs_review:

`bwrap: execvp /home/whitehat/.codex/packages/standalone/releases/0.167.0-x86_64-unknown-linux-musl/bin/codex: No such file or directory`

The preceding CLI inspection succeeded, so the executable existed on the host. Linux Codex permission-profile sandboxing can re-exec its own executable inside the bwrap boundary. The former `:root = deny` configuration had not granted that binary to the sandbox. This revision adds read access **only to the resolved, pinned executable file path**; it does not grant the `~/.codex` tree or any enclosing directory. No fallback to broad sandbox permissions is introduced.

A local canary now also probes that the known system-skills marker under the original HOME remains unreadable when present. It does not read the user's Codex authentication material. All other canaries (control, credentials-copy directory, readonly inputs, symlink, `/proc`, loopback, review write prohibition) remain mandatory.

The old 12H_002 blocked run is never resumed or granted by this package. A fresh 12H_003 preparation, owner-reviewed grant and explicit launch are required. The 12-hour, 48-invocation, token-admission, and experimental boundaries remain unchanged. This is a hosted code/test fix, **not proof the user-local bwrap boundary now passes**. Its actual preflight must still pass on tachy0n.
