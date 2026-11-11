# Phase 4B official tokenizer preflight V3

EVIDENCE-FIRST SOC PHASE 4B OFFICIAL TOKENIZER PREFLIGHT V3

**PHASE_4B_V3_INPUT_GATE = PASS; OFFICIAL_STRUCTURED_OVER_12000 = 0.** All six exact V2 structured requests are copied byte-for-byte into V3. No content, case membership, frozen design, endpoint, compaction policy or historical artifact was changed. No inference was performed.

Previous HEAD: `4c0b3e874c7995903bced75bdc488ddefcb2d15e`. Branch: `phase4b/local-model-pilot`. One local commit; no push.

## Tokenizer custody

Implementation: `mistral_common.tokens.tokenizers.mistral.MistralTokenizer.encode_chat_completion`; `mistral-common==1.11.3`. The exact tokenizer from [published Ministral 3 8B Instruct 2512 weights](https://huggingface.co/mistralai/Ministral-3-8B-Instruct-2512/resolve/5b26027e7b19eeb4b7352e1fed3926375dd2cb4d/tekken.json) is vendored in `experiments/phase4b/tokenizer_preflight_v3/custody/tekken.json`, so counting needs no network or model weights. Revision: `5b26027e7b19eeb4b7352e1fed3926375dd2cb4d`. SHA256: `600bb27946565481ecf51ba8aee252e49b9a68507866080ac9c30185bb312843`.

Public retrieval timestamp: `2026-09-08T01:48:00.455501+00:00`. `custody/identity.json` records URLs, hashes, implementation version and dependency versions; `custody/model_metadata.json` records the publisher repository revision and file list. [Mistral model documentation](https://docs.mistral.ai/models/ministral-3-8b-25-12) associates `ministral-8b-2512` with Ministral 3 8B. OFFICIAL_TOKENIZER_STATUS = VERIFIED for that published tokenizer. Hosted identifier acceptance and billing counts have not been tested.

Historical clarification: V1/V2 already loaded this exact official tokenizer. Their so-called generic/offline estimates counted canonical HTTP JSON text, and V2 gated on a broad reservation. V3 changes the counting scope to the official chat-completion path, not the tokenizer vocabulary or evidence content. `mistral-common` internally depends on `tiktoken` for Tekken encoding; this does not use an OpenAI vocabulary or cl100k encoding.

## Prompt and schema accounting

The official path normalizes all actual system and user/task messages and includes the compact packet, delimiters, special/control tokens and generation prefix. No truncation occurs. `safe_prompt=false`, no tools, no assistant history, and all other frozen configuration is checked. A small user message `Hello!` produces token IDs `[1, 3, 22177, 1033, 4]` (five tokens); the bare string produces two.

**SCHEMA_TOKEN_ACCOUNTING = UNKNOWN.** The frozen adapter uses a direct HTTP request with the schema under `response_format.json_schema`; it does not invoke an SDK parsing helper. The schema is not in the actual client message content. `mistral-common==1.11.3` accepts text/json_object response formats but cannot represent hosted json_schema processing. Its local chat path cannot establish whether the server injects that schema. Metadata placement alone is not proof of constrained-decoding-only behavior.

[Mistral structured-output documentation](https://docs.mistral.ai/studio/conversations/structured-output/custom) describes system-prompt schema injection for the documented helper method. That does not establish the exact server transformation for this direct HTTP request. Accordingly V3 neither invents an exact hosted injection nor declares zero overhead.

A separately disclosed conservative schema allowance is measured by prepending the documented schema instruction, the entire response_format encoded as sorted, indented JSON, and a newline to a hypothetical copy of the system message. Official chat tokenization increases by 1,851 tokens; another 128 tokens covers uncertain schema formatting/framing. The resulting **1,979-token schema-only allowance** is identical for all six cases. This hypothetical message is never substituted into the frozen requests. It is an engineering reservation, not a certified bound on undisclosed hosted behavior.

OFFICIAL_PROMPT_TOKENS / MODEL_VISIBLE_PROMPT_TOKENS name the official count of all actual client messages and model chat framing; they exclude the separately disclosed unknown hosted schema transformation. Complete hosted prompt counting is not certified. The required official gate passes, and the additional schema-allowance gate independently passes.

V2_HEURISTIC_RESERVATION = REPLACED_BY_SCHEMA_ONLY_ALLOWANCE_NOT_CERTIFIED_RETIRED. The blanket +20% +512 is not used in V3. The stronger RETIRED_AFTER_MODEL_SPECIFIC_TOKENIZATION status is deliberately not asserted because complete hosted schema behavior remains unverified. The project budget is still 12,000 model-visible input tokens.

## Six-case table

Historical estimate columns retain the exact V2 canonical-request-text measurements. Ratios compare like counting methods: historical compacted/original to historical RAW, and official structured chat to official RAW chat.

| Case key | Graph case ID | Original structured estimate | Compacted generic estimate | V2 reservation | Official prompt tokens | RAW generic estimate | Original S/RAW | Compact S/RAW | Official S/RAW | Fits 12k |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| evaluation_capability_clear_sequence | `case3_b03588c00e3c64918d01e861041b7cbfe742de1dd0f61a9ac8c20047409ca357` | 48300 | 11016 | 13732 | 9372 | 51804 | 0.932360 | 0.212648 | 0.189345 | YES |
| evaluation_capability_weakening | `case3_6c0614cecbbeda27c4c6acce75004662be160a0bd69de575aa66391664f900f5` | 25558 | 7547 | 9569 | 6057 | 27228 | 0.938666 | 0.277178 | 0.238380 | YES |
| evaluation_capability_competing | `case3_6f5dcad7f34467f32422efef9712565a0c6ff9975f0c633351157fb340a421b4` | 23103 | 6955 | 8858 | 5484 | 24761 | 0.933040 | 0.280885 | 0.238404 | YES |
| evaluation_capability_request_only | `case3_f3bb487beacf47e4111b1896055542097dbccf6d5e82d9932f3952e2d61cc386` | 9544 | 4864 | 6349 | 3466 | 10572 | 0.902762 | 0.460083 | 0.380419 | YES |
| evaluation_capability_clock_ambiguity | `case3_2e71d955942720a7c78b0b7cb0dea2a69c4d6b28bc82a61d13f3b1e5c14e7d91` | 9077 | 4191 | 5542 | 2814 | 10092 | 0.899425 | 0.415279 | 0.326034 | YES |
| evaluation_capability_missing_link | `case3_c38f1f0e6e74a8c4967bb3d5ff86b9ec58d7d9dcc16161092fdd3ea1820aa4e6` | 6609 | 3716 | 4972 | 2356 | 7313 | 0.903733 | 0.508136 | 0.398646 | YES |

## Three distinct sizes and the additional allowance

| Case | Serialized request body bytes | Official model-visible prompt tokens | Configured output ceiling | Schema-only allowance | Input with allowance | Official RAW prompt tokens |
|---|---:|---:|---:|---:|---:|---:|
| evaluation_capability_clear_sequence | 25587 | 9372 | 2000 | 1979 | 11351 | 49497 |
| evaluation_capability_weakening | 18962 | 6057 | 2000 | 1979 | 8036 | 25409 |
| evaluation_capability_competing | 17679 | 5484 | 2000 | 1979 | 7463 | 23003 |
| evaluation_capability_request_only | 14130 | 3466 | 2000 | 1979 | 5445 | 9111 |
| evaluation_capability_clock_ambiguity | 12271 | 2814 | 2000 | 1979 | 4793 | 8631 |
| evaluation_capability_missing_link | 11359 | 2356 | 2000 | 1979 | 4335 | 5910 |

Original structured/RAW ratios remain **0.899425–0.938666**. Compacted structured/RAW ratios remain **0.212648–0.508136**. Official structured/RAW chat ratios are **0.189345–0.398646**. These are deterministic representation-size comparisons, not model performance results. RAW tokenization is offline only; the RAW live arm remains excluded. The same official chat method counts both representations; the disclosed schema allowance is excluded from both official ratio terms.

Provider context limit != project evidence budget: the documented 256k context does not change the frozen 12,000-input-token ceiling. The Phase-4A design explicitly separates 12,000 input and 2,000 output tokens, so no definition conflict was found. Generic token estimate != official model token count. Request body size != model-visible prompt tokens: HTTP JSON keys, escaping and generation settings contribute bytes but are not automatically prompt content. Hosted model != actual local deployment: this prospective pilot tests a hosted proxy for a locally deployable model class, not local hardware, privacy, latency, throughput or energy.

## Manifest, cost and authorization

The V3 manifest prepares six evaluation cases × STRUCTURED_CASE × one response = six maximum live attempts, plus the unchanged deterministic baseline with zero calls. Mistral AI / ministral-8b-2512; no retries, replacements, RAW calls or case substitution. Attempt ceiling 6; dollar ceiling $1.00; input ceiling 12,000; output ceiling 2,000. Endpoint and stop-rule definitions remain bound to the frozen Phase-4A design.

Using the existing $0.15/M input and $0.15/M output assumption: `(29,549 + 6 × 2,000) × 0.15 / 1,000,000 = $0.00623235`. Including six schema-only allowances yields `$0.00801345`. The first is exact arithmetic from official client-prompt counts and configured output ceilings; it is not a claim of exact future hosted billing. Price is budget metadata, not a scientific endpoint.

Each canonical request has its SHA256, graph case ID, compacted packet SHA256, official count, token-ID hash, tokenizer identity hash, task/schema versions and model configuration in the manifest. The manifest binds its implementation, request/count artifacts and custody records. `verify_frozen()` regenerates and checks all bytes/hashes and is the custody prerequisite for a future adapter. No V3 transmission entry point is provided. The existing V1 runtime remains blocked. Any future runtime must verify custody and a new explicit authorization bound to this manifest before transmitting any bytes.

FINALIZED_MANIFEST_V3_SHA256: `2cff0b958bb345570bcc5e201f30d1a7af3b31573ddc61bad5e44a6ec68adf08`. Rebuilding is byte-identical; retrieval timestamps are frozen inputs rather than refreshed during rebuild. Any later experimental design change requires a new manifest, hash and authorization.

## Preservation and validation

V1 manifest SHA256 remains `ff06885f32f537a15a54d9b842601b5a8fca0fb3f1b4b0c85d70fca2c95cec61`; V2 still has no experiment manifest. All files tracked at the required starting HEAD and all historical tag references are recorded and checked. The existing V2 generator reruns lossless compaction on all 60 packets, verifies exact canonical round trips, all task-required fields/facts, contradictions, uncertainty, influenceability annotations, and each fact’s raw provenance resolution. Every regenerated V2 artifact must equal the frozen file; original baselines and all six requests are unchanged.

Rebuild/verify offline: `.venv/bin/python -m evidence_first_soc.tokenizer_preflight_v3.preflight`. Initial creation uses `--write`, which refuses to overwrite differing frozen artifacts. Dependencies are pinned in `experiments/phase4b/tokenizer_preflight_v3/requirements.txt`. Historical tests also use the unchanged `build/phase4b/tekken.json` cache with the same pinned hash.

Validation result: **173 tests passed** in the full suite (`.venv/bin/pytest -q`); 167 existing Pyparsing deprecation warnings. No failures. New tests cover package/artifact pins, tampering, deterministic chat framing, fixed small-fixture IDs, full messages rather than raw strings, schema uncertainty, configuration/schema changes, six reproducible counts, exact 12,000/12,001 boundary, failed-gate manifest suppression, content preservation, all 60 packets, historical V1/V2 integrity, byte-identical manifest rebuild, and denied network access during V3 tests.

EXPERIMENTAL_PROVIDER_CALLS = 0. No evaluation case was transmitted. Public downloads contained no case data. PHASE_4B_LIVE_AUTHORIZATION = NOT_YET_GRANTED. AUTHORIZED = NO.
