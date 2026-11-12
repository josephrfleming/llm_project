# 12H_005 – Authenticated startup and pinned project trust

## Evidence establishing the failure
The owner-provided 12H_004 diagnostic showed an intact event journal,
`WORKER_ADMITTED` and `WORKER_FINISHED` (ordinal 1), with unresolved usage,
exit status 1, `turn.failed`, and no new candidate source beyond AGENTS.md.
The worker error was an expired ChatGPT refresh token. Codex's model-catalog
request also returned `401 token_expired`. `login status` had succeeded but
only confirmed stored login state, not token refreshability. The same run's
configuration received the per-candidate `trust_level = "trusted"` entry and
therefore failed the contract SHA-256 check during export.

The historical 12H_004 run is closed, must remain unmodified, and its spent
usage remains UNKNOWN, not zero. Its grant is consumed and cannot launch 005.

## Repair
- Predeclare `[projects."<exact candidate path>"] trust_level = "trusted"`
  before generating the contract and hashing config bytes.
- Retain readonly restrictions on candidate .codex/.agents/.git/.aws,
  deny-by-default, offline tools, separate immutable inputs, and no extra
  writable roots.
- At launch, after authorizing but before consuming the grant, copy only the
  owner ChatGPT auth file into a new isolated CODEX_HOME and execute the pinned
  CLI's `app-server` locally. Only initialize, initialized and getAuthStatus
  with includeToken=true/refreshToken=true are sent; no inference requests.
- Do not export any token, token hash, raw RPC payload, account identifier,
  stdout or stderr; accept only a valid ChatGPT method and nonempty access
  token in memory. Failure/timeout/unsupported RPC deletes the isolated auth
  copy and blocks without consuming the grant.
- Reject any configuration mutation during auth probe. On success, store only
  a safe summary receipt in control/AUTH_REFRESH_PREFLIGHT.json.
- Continued token validity for 12h or model availability is NOT proven.

## Explicitly not performed
No developer inference, live experimental transport, acquisition, GitHub
write, old-result edit, reservation release, or historical rescore. CLI auth
refresh on tachy0n must be performed by its owner. Tests use local synthetic
processes, not real authentication or workstation sandboxing.

## References (protocol documentation)
- https://learn.chatgpt.com/docs/auth?surface=cli
- https://github.com/openai/codex/blob/main/codex-rs/app-server-protocol/src/protocol/v1.rs
- https://github.com/openai/codex/blob/main/codex-rs/app-server/tests/suite/auth.rs
