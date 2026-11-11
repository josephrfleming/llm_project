# Signed development authorization

This is a separate immutable layer over an existing ResponseDecision. The review
pairing is APPROVE_REVIEW_DECISION_ONLY / REQUIRE_REVIEW; the separate simulation
pairing is AUTHORIZE_SIMULATED_ACTION_ONLY / SIMULATE_CONTAINMENT. Neither can authorize
enforcement, commands, PIDs, paths, destinations or executable parameters. NO_ACTION
and NOT_APPLICABLE responses cannot create requests under this closed contract.

REQUIRE_REVIEW != AUTHORIZED. AUTHORIZED != EXECUTED, SAFE or EFFECTIVE.
DENIED != INVALID. EXPIRED != DENIED. A valid syscall outcome and INVESTIGATE are
not authority to act. Original response, Candidate and Case artifacts are unchanged.

## Trust and dependencies

The verifier uses the existing audited `cryptography` Ed25519 API in process.
`cryptography` is an optional `authorization` dependency; unavailable verification
fails closed. No signer is present in the application CLI. No key is inferred from
usernames, ownership, environment variables or approval Booleans. Every command
requires an explicit `--policy` containing trusted approver public keys. Establish
that policy's authenticity and human control of signing keys outside this application.
A signature demonstrates key possession, not independent evidence of human intent.
Policy compromise or replacement of the entire trust root is outside this contract.

The normal project venv supplies cryptography 50.0.2 from the independently
verified local wheel transaction documented in [normal_runtime_closeout.md](normal_runtime_closeout.md).
No system-site injection or fallback is needed. Historical demonstrations remain
unchanged; their system-path harness is not the reproducible runtime recipe.

The review instance of the closed policy schema (`schemas/authorization_policy.schema.json`) includes:
schema_version=development-authorization-policy/1.0.0, policy_id, version,
development=true, trusted_approvers[{approver_id, public_key_hex}], exact
permitted_response_policy_ids, permitted_action_classes=[REQUIRE_REVIEW],
allowed_scope=APPROVE_REVIEW_DECISION_ONLY, maximum_lifetime_seconds (1..3600).
No wildcard response-policy IDs, duplicate identity/key or unlimited lifetime is valid.
Exact policy bytes are hashed and preserved; trust changes require a new policy and request.

## Commands and separate signing

```text
soc --data-dir STORE authorization request RESPONSE_ID --policy TRUSTED_POLICY.json
soc --data-dir STORE authorization approve REQUEST --policy TRUSTED_POLICY.json --signed-payload PAYLOAD.json --signature SIGNATURE.hex
soc --data-dir STORE authorization deny REQUEST --policy TRUSTED_POLICY.json --signed-payload PAYLOAD.json --signature SIGNATURE.hex
soc --data-dir STORE authorization show AUTHORIZATION_ID --policy TRUSTED_POLICY.json
soc --data-dir STORE authorization explain AUTHORIZATION_ID --policy TRUSTED_POLICY.json
soc --data-dir STORE authorization verify AUTHORIZATION_ID --policy TRUSTED_POLICY.json
soc --data-dir STORE authorization replay RECEIPT --policy TRUSTED_POLICY.json
soc --data-dir STORE authorization replay RECEIPT --policy TRUSTED_POLICY.json --historical-at ISO_TIMESTAMP
```

Requests default to current UTC time, a fresh 128-bit nonce and the policy lifetime
ceiling. Optional `--lifetime-seconds` can shorten it; `--nonce` supports reproducing
an externally chosen nonce. Same response/policy/time/nonce inputs produce the same
request. A fresh request distinguishes a new review episode.

The human reviewer must independently inspect request, exact response and policy,
then prepare `SignedAuthorization` (`schemas/signed_authorization.schema.json`):
request_id, SHA-256 of exact request.json bytes, response_decision_id and exact
response receipt SHA-256, authorization_policy_sha256, approver_id,
SHA-256 of the 32 raw public-key bytes, authentication_method=ED25519,
decision=APPROVE or DENY, approval_scope=APPROVE_REVIEW_DECISION_ONLY,
proposed_action_class=REQUIRE_REVIEW, issued_at, expires_at. No private key belongs
in this JSON, repository, fixtures, build outputs, receipts or logs.

Sign exactly `signing_bytes(payload)` from `policy.authorization`: ASCII domain
`evidence-first-soc/development-review-authorization/1`, followed by one NUL byte,
followed by canonical JSON of the validated SignedAuthorization plus a newline,
encoded as UTF-8. Canonicalization reuses the endpoint sorted-key compact JSON
utility and Pydantic JSON serialization (including timezone-aware timestamps).
The external signer produces a 64-byte Ed25519 signature; SIGNATURE.hex contains
128 lowercase hex characters, optionally followed by whitespace. The CLI verifies
the supplied signature; it never signs. `approve` rejects a signed DENY and vice versa.

## Binding, time and replay

The signed request hash transitively binds Candidate/Case identities and content,
raw response hash, canonical response content, response policy/version/hash,
routing index/snapshot, source locators/boot/session, claim references, action,
scope, nonce, creation time, request expiration ceiling and authorization policy.
Verification replays original response evidence, compares preserved request/response
bytes and policy to the explicit trusted policy, checks the allowlisted identity/key,
verifies the signature and checks all time bounds. The reusable API is
`verify_authorization(receipt, trusted_policy_bytes, store, clock=...)`.
It returns a closed VerificationResult; Boolean conversion raises. Compare the
authorization_state explicitly and do not treat HISTORICAL results as CURRENT.

Timezone-aware absolute timestamps are required. Time range is 2020..2100.
`request.created_at <= issued_at < request.expires_at_ceiling`,
`issued_at < expires_at <= request.expires_at_ceiling`, and lifetime must be within
the policy maximum. Verification before issuance is INVALID; at or after expiration
it is EXPIRED. No clock skew allowance or host-clock-compromise protection is claimed.
Tests inject clocks rather than sleep. No CLI flag overrides the current clock for
approve/verify; only replay offers explicitly labeled historical evaluation.

Immutable decision receipts record validity at the signed issuance time in verified_at,
not the submission wall clock. Current validity is recomputed separately on every
show/explain/verify/replay. A historically valid approval can therefore be EXPIRED
now. DENY is a first-class signed immutable artifact; later APPROVE produces another
artifact and does not mutate it. Approval does not supersede a denial globally:
there is no active-authorization selection or enforcement system.

Artifacts use existing Store.immutable_write under STORE/authorization/requests/ID
and STORE/authorization/decisions/ID. Request/policy/response snapshots, signed
payload, public identity, signature, receipt and binding hashes are retained.
Receipt metadata is reconstructed on replay; malformed, unknown, tampered or
unsupported signatures are INVALID. Changed response/policy/scope/action cannot
reuse an old authorization. Historical replay still requires trusted current local
artifacts and matching implementations; it is not an independent archive authenticator.

The next separate executor would need an allowlist of concrete actions, a privilege
boundary, current target checks and immediate current authorization revalidation.
It must not consume this review-only scope as permission for a system action.
No enforcement dispatcher or IPS-effectiveness validation exists here.

The separate development simulation contract now adds the closed pairing
AUTHORIZE_SIMULATED_ACTION_ONLY / SIMULATE_CONTAINMENT. It uses the same Ed25519
signing bytes/domain, explicit trust policy and verifier. The protocol's historical
`signed-review-authorization/1.0.0` name is retained for byte compatibility; scope
and action in the signed payload determine authority. Review-only grants remain
review-only. See [executor.md](executor.md) for the non-enforcing simulation boundary
and the exact pinned legacy review-revision compatibility rule.
