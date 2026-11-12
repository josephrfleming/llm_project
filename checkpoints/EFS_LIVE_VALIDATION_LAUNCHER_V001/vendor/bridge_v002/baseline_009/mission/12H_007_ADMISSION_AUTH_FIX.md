# 12H_007: retry-safe pre-admission and authentication readiness

## Evidence, not assumptions
The owner diagnostic establishes an unused authorization, no worker journal,
and passing launch isolation checks. Code inspection establishes the create-only
receipt collision. The failed authentication response was not retained by 006;
we cannot infer that valid credentials were rejected or that they were expired.
The engineering defect is the missing discriminating evidence and fragile test,
not a proven diagnosis of the account's current state.

## State and evidence design
`launch` locks `control/LAUNCH.lock` through submission. It revalidates the exact
contract/grant after acquiring the lock, rejects a consumed marker or worker
journal, and checks prior attempt inventories. Every attempt has a new directory
under `control/launch-attempts/`. Its `ATTEMPT.json`, `ISOLATION.json`,
`CREDENTIAL_IMPORT.json`, `AUTH_READINESS.json`, `READY.json`, and `RESULT.json`
are create-only, as applicable to the stage reached. No prior receipt is replaced.
`RESULT.json` inventories all preceding attempt evidence. An abrupt interruption
that leaves no terminal result requires review rather than an automatic retry.
The state display is replaceable; it is not authorization. The actual grant and
consumption marker remain authoritative, with expiry rechecked after network I/O.
The consumed marker binds the successful attempt and READY.json digest. Creation
of that marker still precedes any systemd submission. Any uncertainty after it
is created remains consumed. No automatic service/campaign resumption exists.

## Authentication protocol
The client initializes the pinned Codex app-server, reads account metadata, and
requires a successful live `account/rateLimits/read`. It never requests an access
token. The v2 account response is supported; only an explicit method-not-found
permits metadata-only v1 `getAuthStatus` with `includeToken=false`. Both paths
must still complete the account-backend call. Known single-bucket and per-limit
response layouts are accepted without assuming an email, plan, balance or quota.
After an explicit backend authentication rejection, at most one forced refresh
is requested and backend acceptance must then succeed. Unsupported protocols,
malformed JSON, duplicate keys, unknown shapes, wrong auth mode, oversized output,
unexpected server requests, timeouts and service errors all fail closed. Only
local error labels/numeric codes reach receipts, never tokens or raw responses.
API-key and externally managed-token modes are not fallback paths. The RPCs are
non-generative; model access and real command execution remain unproven until
the explicitly authorized execution workers run. No quota reset or purchase RPC
is issued. Readiness is point-in-time evidence, not twelve-hour availability.

## Credential lifecycle
The original owner auth source is never modified. A private staged copy is reused
on ordinary pre-admission retries, retaining any legitimate Codex token rotation.
An explicit `refresh-auth` command may atomically import a renewed owner login
before consumption only, recording a nonsecret receipt without changing the
contract, grant, prior receipts or model state. It does not initiate login or
network activity. Credential contents or content hashes never enter receipts.
Private authentication files are not research evidence and are never exported.
Normal consumed-run cleanup remains in place. Concurrent copies of the same
login can still contend at the authentication service; no global credential
coordination or credential-source writeback is claimed.

## Scope invariants
No filesystem/network grants change. The two model-mediated command checks,
48-worker ceiling, twelve-hour envelope, token admission semantics, unknown-usage
stop, frozen files, research mission and acceptance gates remain unchanged.
No old grant is transferred or reset. No historical experiment is rerun, score
changed, reservation released, or live validation authorized.

## Tests and limits
See CONTROLLER_TEST_RESULTS.json and the external fresh-extraction validation.
Tests include actual local RPC simulator processes, abrupt process exit, locks,
failed/auth-retry progression, immutable receipt checks, consumed-marker refusal,
explicit credential import, failed exports and existing gate-to-development flows.
Codex, systemd and external authentication boundaries are synthetic in these tests.
Construction is self-reviewed, not an independent security audit.
