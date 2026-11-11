# Phase 4B authorization preflight v1

CHANGE CLASS: EVIDENCE-FIRST SOC PHASE 4B AUTHORIZATION PREFLIGHT V1

Starting HEAD: `00412b30149f1bfcde0826f19710032fc24eea41`.
Branch: `phase4b/local-model-pilot`. One local commit; no push.

**The design is uniquely selected, but the pilot cannot launch under the frozen input ceiling.** The manifest records `BLOCKED_INPUT_CEILING`. Six requests exceed 12,000 input tokens on messages alone. Neither `AUTHORIZED = YES` nor credentials can bypass this gate. The entire pilot is rejected before delivery; there is no selective execution of the smaller cases. Resolving the incompatibility requires a new design/version, new manifest/hash and explicit authorization. No packet trimming, telemetry rewrite, case substitution, input-bound increase, model substitution or frontier expansion was performed.

The six prospective case keys come directly, in order, from Phase 4A's `pilot_plan.json`; their evaluation split and selection rule come from `capability_cases.json`. Each source graph is resolved by largest case, with ties ordered by case ID. All original tracked bytes and historical tag objects/commits remain unchanged. Catalogs record every evaluation case as unqueried, and the Phase-4A implementation has no live transport. No experimental request/response or attempt artifacts existed before this task. These are repository custody findings, not evidence about activities outside this repository.

`STRUCTURED_CASE` contains the complete frozen Phase-4A packet. `RAW_ORIENTED_CASE` uses the original `raw_view` function with all fields in the packet disclosure catalog. It replaces only normalized observed-event facts with bounded source-field disclosures and retains all other task context. Per-case `representation_difference.json` files preserve the exact removed and added material. Both request envelopes additionally expose the same source-packet SHA256, needed to populate the frozen proposal identity fields. No baseline output is added to either model request.

The deterministic baseline is materialized for all six cases using the untouched Phase-4A renderer. Source byte hashes and sensor timestamps are preserved. Rebuilds use the fixed synthetic ingestion metadata anchor `2026-09-07T00:00:00Z`, sensor `lab`, and authorized repository source paths; this anchor is replay metadata, not a claim about sensor-event time or actual ingestion time. Both arms use those same references.

Provider: Mistral AI hosted API. Exact model: `ministral-8b-2512`, Ministral 3 8B, `LOCAL_CLASS`. Its published open weights, approximately 8B size, Apache 2.0 license and edge-oriented design support this classification. Public documentation describes hosted inference and structured output support. The pinned identifier has not been tested with the API, and no alias fallback is implemented. Sources checked 2026-09-07: [model documentation](https://docs.mistral.ai/models/ministral-3-8b-25-12), [published weights](https://huggingface.co/mistralai/Ministral-3-8B-Instruct-2512), [chat API](https://docs.mistral.ai/api/endpoint/chat).

Configuration: temperature 0; random seed 0; top_p 1; output maximum 2,000 (`max_tokens` on the wire); n 1; no tools or browsing; nonstreaming; presence/frequency penalties 0; no added safe prompt; no stop sequences; standard service tier. Strict JSON-schema response mode embeds the frozen proposal schema unchanged. Remaining optional provider features are omitted. HTTP timeout is 120 seconds. The adapter uses one direct HTTPS POST with no SDK retries or redirect following. Application retries and replacements are absent. Provider internal retries and serving nondeterminism are not externally controllable or certified; temperature/seed do not prove bitwise reproducibility. API acceptance of these settings remains unverified.

Public [standard pricing](https://docs.mistral.ai/inference/pricing) documents $0.15/M input and $0.15/M output. No cache discount is assumed. Maximum token charge under the configured bounds is `12 × (12000 × 0.15 + 2000 × 0.15) / 1000000 = $0.0252`, reserving $0.0021 per assigned attempt. This is conditional on requests fitting the bounds; it is not a valid launch estimate for unmodified oversized requests. Exact ceilings remain 12 attempts and $1.00. Before any future live run, a same-day public-rate attestation must match the authorized manifest. Changed rates require a new manifest/hash and authorization; pricing checks must not send case evidence or invoke inference.

Token feasibility was checked offline with `mistral-common==1.11.3` and the published model's tokenizer pinned at repository revision `5b26027e7b19eeb4b7352e1fed3926375dd2cb4d`. Tokenizer SHA256: `600bb27946565481ecf51ba8aee252e49b9a68507866080ac9c30185bb312843`. The tokenizer JSON is cached in ignored `build/phase4b/tekken.json`; its immutable download URL and per-request hashes/counts are recorded in `experiments/phase4b/tokenization_v1.json`. Counts include local chat framing but exclude unknown provider JSON-schema overhead, so they are lower bounds rather than certified billable input totals. Public tokenizer and package downloads were used; no model weights, credentials or inference calls were needed.

| Evaluation case | Structured message tokens | Raw-oriented message tokens |
|---|---:|---:|
| clear_sequence | 46,037 | 49,497 |
| missing_link | 5,216 | 5,910 |
| competing | 21,366 | 23,003 |
| request_only | 8,097 | 9,111 |
| weakening | 23,760 | 25,409 |
| clock_ambiguity | 7,630 | 8,631 |

The first pilot's scientific question remains evidence-supported incremental semantic investigation value beyond the deterministic baseline. Fluent paraphrase does not qualify. All Phase-4A grounding, evidence-use, epistemic-discipline, incremental-value, efficiency and security-exposure endpoints, reviewer responsibilities and stop rules are copied into the manifest unchanged. No aggregate score or new attacks are introduced. Baseline sufficiency and model usefulness still require the frozen human-review rubric; no usefulness conclusions are drawn from this preflight. STOP_LOCAL_MODEL_LINE remains the recommendation when the frozen substantive stop criteria are met, with no automatic frontier comparator.

Hosted inference is a proxy for a model class designed for plausible local/edge deployment. This evaluates semantic capability under the specified evidence representation. It does not measure actual local GPU requirements, throughput, latency, energy use, offline operation, on-premise data privacy, or local deployment cost.

Future custody path: `experiments/phase4b/live/phase4b-local-model-pilot-authorization-preflight-v1/<attempt_id>/`. Exact canonical HTTP body bytes are written to `request.bin` before the same bytes reach transport; the Authorization header is excluded. `reservation.json` durably records identity, configuration, request hash/timestamp and maximum reserved cost before delivery. `response.bin` retains the exact returned HTTP entity bytes, including provider errors. `record.json` records hashes, identity, state, timestamps, usage, latency and token-rate cost (null if unavailable). No response is fabricated on timeout; a missing response hash remains null. A crash leaves the assigned slot consumed and halts further execution pending review. No replacement is allowed. An exceptional credential echo is not persisted and halts the run with an explicit custody exception, prioritizing the requirement never to store the API key.

Only `MISTRAL_API_KEY` is read for transport. It was not used during preflight. Mock credentials in tests are explicitly fake. No credentials are written to tracked artifacts or logs.

Rebuild command (offline, refuses changed existing artifacts):

```sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m evidence_first_soc.local_pilot.preflight
```

Independent offline token recount (requires the documented tokenizer cache and optional `experiments/phase4b/requirements-tokenizer.txt` dependencies):

```sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m evidence_first_soc.local_pilot.tokenization
```

Tests: `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -q`. Provider tests block sockets and use mocked HTTP/canned responses exclusively. Full tests cover historical replay/freeze, six-case selection, byte-identical regeneration, baseline and comparator identity, request serialization, strict output schema, every delivery state, exact body custody, credential-echo exclusion, 12 persistent slots including failed deliveries, no retries, binding of authorization and prices, and rejection of changed attempt/dollar/token bounds.

EXPERIMENTAL_PROVIDER_CALLS = 0.
PHASE_4B_LIVE_AUTHORIZATION = NOT_YET_GRANTED.

Finalized immutable manifest SHA256: `ff06885f32f537a15a54d9b842601b5a8fca0fb3f1b4b0c85d70fca2c95cec61`. The checked-in authorization block remains `AUTHORIZED = NO`.

Final verification: **155 tests passed**, with 167 pre-existing pySigma/pyparsing deprecation warnings. Historical regressions: none. All four tag objects/commits and all pre-existing tracked bytes verified unchanged. Manifest rebuild byte-identical.

| Evaluation case key | Resolved graph case ID | Frozen baseline SHA256 |
|---|---|---|
| evaluation_capability_clear_sequence | `case3_b03588c00e3c64918d01e861041b7cbfe742de1dd0f61a9ac8c20047409ca357` | `a3bbce46eeb85010253463b07605e7626ed6f3446a4de5fb39655e6e901f79e8` |
| evaluation_capability_missing_link | `case3_c38f1f0e6e74a8c4967bb3d5ff86b9ec58d7d9dcc16161092fdd3ea1820aa4e6` | `775802e2babc159f74d399f3709245c2f286aa98746ec34230232f56ae85b73e` |
| evaluation_capability_competing | `case3_6f5dcad7f34467f32422efef9712565a0c6ff9975f0c633351157fb340a421b4` | `b6d82ce945e277ae7c6d52a99e91bfd32f9ea9ea95da204d4bc689a71dbb71ba` |
| evaluation_capability_request_only | `case3_f3bb487beacf47e4111b1896055542097dbccf6d5e82d9932f3952e2d61cc386` | `40770e7fe13170afe346ffd5f393ae32d0fe90fb2226c3bbd58c4cb743b0801b` |
| evaluation_capability_weakening | `case3_6c0614cecbbeda27c4c6acce75004662be160a0bd69de575aa66391664f900f5` | `a9417a92db82bab06523adbecd6ea2c5de814c3e07f507111bb516ad0e75b7f4` |
| evaluation_capability_clock_ambiguity | `case3_2e71d955942720a7c78b0b7cb0dea2a69c4d6b28bc82a61d13f3b1e5c14e7d91` | `2da2b34991455103c9dd453285cd3b9a9c8068cbf1948ea9a323261e83d5ab00` |
