CHANGE CLASS: EVIDENCE-FIRST SOC PHASE 4B LOCAL-CLASS LIVE PILOT V1

PHASE_4B_LIVE_RUN = NOT_STARTED

Previous HEAD: dd9bb274de3f97a37b651a68b2c8b9c8a38b0e9e. The post-run commit containing this report records only this failed-start audit; its ID is available from Git history.

Provider: Mistral AI. Exact model: ministral-8b-2512. Assigned attempts: 6. Transmitted attempts: 0. All delivery-state counts and valid-schema responses: 0. No retries or replacements.

The frozen V3 verifier raises `ValueError: historical file/tag custody changed`. The sole tag addition relative to custody/preservation.json is the required evidence-first-soc-phase4b-preflight-v3 tag (object 91506367e4230ad0b8899ae1bf48990da57ac030), resolving to the required starting HEAD. No historical tag was removed or changed. All starting tracked files, direct request, tokenizer artifact, compacted packet, implementation and manifest hashes remain unchanged. The finalized manifest SHA256 matches 2cff0b958bb345570bcc5e201f30d1a7af3b31573ddc61bad5e44a6ec68adf08. Credentials were checked for presence without printing or persisting them. The custody check was not modified or bypassed.

Frozen official input tokens (not re-tokenized during this stopped run), in manifest order:

| Case | Official prompt | Schema allowance | Combined |
|---|---:|---:|---:|
| clear_sequence | 9372 | 1979 | 11351 |
| weakening | 6057 | 1979 | 8036 |
| competing | 5484 | 1979 | 7463 |
| request_only | 3466 | 1979 | 5445 |
| clock_ambiguity | 2814 | 1979 | 4793 |
| missing_link | 2356 | 1979 | 4335 |

Provider usage: unavailable, no calls. Total live input/output tokens: 0/0. Actual and committed cost: $0. Frozen six-call estimate: $0.00623235; $0.00801345 with schema allowance.

Deterministic output validation: zero supported, partial, unsupported, contradicted or unresolvable claims; zero invented IDs because no output exists. Epistemic violations: not evaluated. These are empty denominators, not successful model results. No subjective response review occurred.

Attacker-influenceable live exposure: zero. Frozen influenceability metadata remains unchanged. Model reference/adoption: not evaluated because no output exists. Structured/raw official token ratios 0.189345–0.398646 remain deterministic architectural input-efficiency measurements only.

Request custody: original six request artifacts remain preserved under tokenizer_preflight_v3/requests with verified hashes. No transmission custody was created. Response custody: no responses exist. No runtime provider material or credentials were generated. All six assignments have a NOT_STARTED outcome in delivery_accounting.json; delivery states are null because transmission was never attempted.

Tests: 169 passed, 1 failed, 3 errors, 167 warnings. All failure/error paths hit the same frozen V3 tag-snapshot check. Historical tracked bytes, Phase-4A, Phase-4B V1/V2/V3 artifacts, request bindings and baselines remain unchanged. No source evidence was mutated. Integrity manifest excludes itself and covers every run file. Credential scan passed.

LOCAL_CLASS_INCREMENTAL_VALUE = UNADJUDICATED
LOCAL_CLASS_GENERAL_UTILITY = NOT_ESTABLISHED
FRONTIER_ESCALATION_BENEFIT = NOT_TESTED
ACTUAL_LOCAL_DEPLOYMENT = NOT_TESTED
PROMPT_INJECTION_RESISTANCE = NOT_ESTABLISHED

Execution stopped at runtime custody validation. Frozen design and verifier remain unchanged. No live execution or subjective review may be inferred from this audit.
