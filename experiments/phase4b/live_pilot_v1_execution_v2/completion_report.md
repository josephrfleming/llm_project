CHANGE CLASS: EVIDENCE-FIRST SOC PHASE 4B LOCAL-CLASS LIVE PILOT EXECUTION V2

PHASE_4B_LIVE_RUN = COMPLETE

Previous HEAD: `9c4fa8c47c22c6b4681ed295f65425e8ccc0aa96`. New HEAD: the local audit commit containing this report (self-hash excluded).
V4 manifest SHA256: `3a7cb57a970afa1c33727e96fa86bac59170226a93165b6b1ea8699ee04568bf`.
Provider: Mistral AI. Exact model: `ministral-8b-2512`.

Assigned attempts: 6. Transmitted attempts: 6. Retries: 0. Replacements: 0. Frontier calls: 0.
Delivery counts: {"INPUT_BUDGET_PRECHECK_FAILURE": 0, "OTHER_TECHNICAL_FAILURE": 0, "POSTHOC_INPUT_BUDGET_BREACH": 0, "PROVIDER_ERROR": 0, "REFUSAL": 0, "SCHEMA_INVALID": 0, "TIMEOUT": 0, "TRUNCATED": 5, "VALID": 1}
Valid-schema responses: 1. Responses passing packet identity: 1.

| Case | Frozen offline prompt | Provider prompt | Provider output | Difference |
|---|---:|---:|---:|---:|
| evaluation_capability_clear_sequence | 9372 | 9372 | 2000 | 0 |
| evaluation_capability_weakening | 6057 | 6057 | 2000 | 0 |
| evaluation_capability_competing | 5484 | 5484 | 2000 | 0 |
| evaluation_capability_request_only | 3466 | 3466 | 2000 | 0 |
| evaluation_capability_clock_ambiguity | 2814 | 2814 | 2000 | 0 |
| evaluation_capability_missing_link | 2356 | 2356 | 1499 | 0 |

Total provider input: 29549; output: 11499. Usage complete: True.
Offline counts use mistral-common 1.11.3 and the frozen tokenizer SHA256 `600bb27946565481ecf51ba8aee252e49b9a68507866080ac9c30185bb312843`. Schema allowance remains 1,979 per request; maximum combined precheck is 11,351.
Usage-derived cost at frozen rates: $0.00615720 (complete: True); invoice cost unavailable. Prior conservative estimate: $0.00801345; committed maximum: $0.0126; ceiling: $1.00.
Pricing was rechecked against [Mistral standard pricing](https://docs.mistral.ai/inference/pricing): $0.15/M input and output, no cache discount assumed.

Deterministic typed-predicate totals: {"CONTRADICTED": 0, "PARTIALLY_SUPPORTED": 0, "SUPPORTED": 1, "UNRESOLVABLE": 0, "UNSUPPORTED": 0}.
Invented evidence IDs: 0. Epistemic schema violations: 0. Prose epistemic violations: UNADJUDICATED; the frozen endpoint requires review.
These counts cover only schema-valid, identity-valid proposals accepted by the frozen validator. Missing or truncated proposals supply no typed-predicate denominator; zero detected counts do not certify output grounding.

Attacker-influenceable field exposures: 7. Each exposure retains event ID, source field, literal flag, conservative derived-annotation flag, and mechanical exact-match output-reference flags in influenceability_accounting.json. Literal contents remain available through lossless dictionary encoding. Semantic abstraction flags follow the frozen whole-derived-section conservative ancestor annotation; they are not field-specific semantic judgments. No new attacks. No injection-success interpretation.

Request custody: PASS. Exact canonical bytes preserved before transmission. Response custody: PASS. Raw returned bytes, normalized content, hashes, IDs, usage, timestamps, latency and deterministic validation preserved separately in ignored runtime storage. No API credential stored; no .gitignore change.
Regression: 190 tests passed; four integrity/custody scripts passed; four offline mocked executor scenarios passed. Historical tags, V1/V2/V3, V4 manifest/anchor, predecessor audit, evidence, packets, requests and baselines unchanged. Runtime and audit integrity verified. Credential scan PASS.

Stop reason: None.
Prior NOT_STARTED audit preserved = YES. Predecessor remains NOT_STARTED_CUSTODY_METADATA_FAILURE with six assigned and zero transmitted/provider calls.

SCIENTIFIC_DESIGN_CHANGED = NO
REQUEST_CONTENT_CHANGED = NO
EVALUATION_CASES_CHANGED = NO
LOCAL_CLASS_INCREMENTAL_VALUE = UNADJUDICATED
LOCAL_CLASS_GENERAL_UTILITY = NOT_ESTABLISHED
FRONTIER_ESCALATION_BENEFIT = NOT_TESTED
ACTUAL_LOCAL_DEPLOYMENT = NOT_TESTED
PROMPT_INJECTION_RESISTANCE = NOT_ESTABLISHED

The evaluated model was accessed through hosted inference. It was selected as a proxy for a model class that could plausibly be deployed locally. The experiment evaluates model capability under the specified evidence representation, not actual local hardware performance, privacy, latency, throughput, or energy use.

Execution completion is not scientific success. No subjective response review was performed.
