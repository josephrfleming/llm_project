# Evidence basis and external compatibility sources

## Received artifacts (primary project evidence)
- REVIEW_PACKET(1).zip, SHA256 534b7cb2f2fa134834b701ae2f6cc9e4087d8c27e15b70af63cb1207492c8c76.
- EFS_PROVIDER_RUNNER_DEV_12H_005.zip, SHA256 40e099d9ebc601c22337e947e093089cf382e8a21f7f1f3aa2556c562d19bee1.
- Owner-pasted WORKER-0001.json diagnostic: execution host disabled on two attempts.
  The worker report/raw streams are not in the received ZIP. This distinction is
  preserved in RECEIVED_12H_005_PACKET_REVIEW.json and the current checkpoint.

## Official external implementation, exact installed release
Inspected November 11, 2026; these are implementation references, not proof of
what the owner's installed binaries did. Their hashes are pinned locally at
new preparation rather than inferred from these URLs.

1. OpenAI Codex rust-v0.167.0, code-mode/src/remote_session.rs, especially
   DisabledCodeModeSessionProvider and the default ProcessOwned provider:
   https://raw.githubusercontent.com/openai/codex/rust-v0.167.0/codex-rs/code-mode/src/remote_session.rs
2. OpenAI Codex rust-v0.167.0, install-context/src/lib.rs, especially
   code_mode_host_program, bundled_resource and from_package_bin_dir:
   https://raw.githubusercontent.com/openai/codex/rust-v0.167.0/codex-rs/install-context/src/lib.rs

The first corroborates the exact disabled-host error. The second specifies the
known package-bin/helper resolution. Current general configuration documentation
alone is not sufficient evidence for this version-specific feature.


## 12H_007 external verification versus owner/artifact evidence

Owner terminal diagnostics establish the unused 006 grant, missing worker journal,
and passing isolation receipts. The original 006 ZIP establishes implementation
behavior. The missing failed RPC response is not reconstructed or assumed.

Primary sources checked during 007 construction:
- https://developers.openai.com/codex/app-server (official redirect to learn.chatgpt.com/docs/app-server)
  Documents account/read, metadata, account/rateLimits/read, single/per-limit views.
- https://raw.githubusercontent.com/openai/codex/rust-v0.167.0/codex-rs/app-server/src/request_processors/account_processor.rs
  get_auth_status_response does not by itself prove backend acceptance; the rate
  limits handler requires account auth and makes an authenticated BackendClient
  request, returning errors on failures. This supports the engineering choice,
  but is not evidence of the owner's actual successful RPC or runtime identity.
- https://raw.githubusercontent.com/openai/codex/rust-v0.167.0/codex-rs/app-server-protocol/src/protocol/v1.rs
  Defines optional auth token/status fields; no requirement that exported token
  presence establish model access is inferred.
- https://developers.openai.com/codex/auth
  Documents the sensitive auth cache and authentication storage mechanisms.

No credential, user account ID, plan/credit balance or live model request was
needed for this construction. Auth protocol fixtures are explicitly synthetic.
