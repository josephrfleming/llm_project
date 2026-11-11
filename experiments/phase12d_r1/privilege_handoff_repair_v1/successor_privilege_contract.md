# Successor privilege contract

1. Human interactive terminal; verify the frozen successor files before authentication.
2. `/usr/bin/sudo -v` is the only interactive authentication step.
3. `/usr/bin/sudo -n -- /usr/bin/true` must succeed in that terminal context.
4. Python repeats that exact noninteractive validation before any service, capture or smoke action. Failure stops with CAPTURE_PRIVILEGE_AUTHORIZATION = NOT_AVAILABLE and SMOKE_ACTIONS_EXECUTED = 0. No port bind, session directory or traffic-producing code precedes it. Validation is repeated at capture launch to fail closed on expiration.
5. Launch frozen Zeek using the argv in protocol_delta.json: timeout --foreground, existing bounds, sudo -n --, unchanged Zeek suffix. Capture retains the terminal session, has DEVNULL stdin, and combined file diagnostics. Services retain their historical isolation.
6. Readiness must precede actions. This revision contains no authorized successor smoke session manifest, so the smoke entry point stops before services even with valid authorization.

No sudo -S, askpass, sudo -E, stored credentials, environment password, persistent capabilities or sudoers edits. Credential expiry or command-specific policy denial is a failure, never a reason to prompt in the child. A successful true probe does not guarantee command-specific Zeek permission; readiness and the separate real preflight remain required.
