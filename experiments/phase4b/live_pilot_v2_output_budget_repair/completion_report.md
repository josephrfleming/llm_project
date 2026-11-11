CHANGE CLASS: EVIDENCE-FIRST SOC PHASE 4B OUTPUT-BUDGET-REPAIR LIVE PILOT V2

PHASE_4B_LIVE_RUN = COMPLETE

Previous HEAD: `8eb3f8815a5bd40d63bfd8d3ded566dfa7f663d2`. New HEAD: the local audit/results commit containing this report (self-hash excluded).
V5 manifest SHA256: `53a6fbdd0bb1209697e73839d1a89feee569228c8368cf8dc77b7e672d10117d`.
Provider: Mistral AI. Exact model: `ministral-8b-2512`.
Assigned/transmitted attempts: 6/6. Retries/replacements/frontier calls: 0/0/0.
Delivery-state counts: {"INPUT_BUDGET_PRECHECK_FAILURE": 0, "OTHER_TECHNICAL_FAILURE": 0, "POSTHOC_INPUT_BUDGET_BREACH": 0, "PROVIDER_ERROR": 0, "REFUSAL": 0, "SCHEMA_INVALID": 0, "TIMEOUT": 0, "TRUNCATED": 0, "VALID": 6}.
8,000-token ceiling hits: 0. STOP_OUTPUT_EXPANSION = NOT_TRIGGERED.
Valid-schema responses: 6. Packet-identity-valid responses: 6.

| Case | Provider input | Provider output | finish_reason | Delivery |
|---|---:|---:|---|---|
| evaluation_capability_clear_sequence | 9372 | 3208 | stop | VALID |
| evaluation_capability_weakening | 6057 | 2025 | stop | VALID |
| evaluation_capability_competing | 5484 | 2815 | stop | VALID |
| evaluation_capability_request_only | 3466 | 2269 | stop | VALID |
| evaluation_capability_clock_ambiguity | 2814 | 2392 | stop | VALID |
| evaluation_capability_missing_link | 2356 | 1529 | stop | VALID |

Total provider input/output: 29549/14238. Usage complete: True.
Frozen offline input counts remain 9,372; 6,057; 5,484; 3,466; 2,814; 2,356. Schema allowance is 1,979 per request. All prechecks retain 12,000 input and 8,000 output; maximum combined context allowance is 19,351. Per-case provider/offline deltas are retained in token_accounting.json.
Usage-derived cost: $0.00656805 (complete: True). Estimated maximum: $0.01163235, or $0.01341345 with schema allowance. Committed maximum: $0.018; authorized ceiling $1.00. Invoice cost unavailable.
Rates remain $0.15/M input and output, checked against [Mistral pricing](https://docs.mistral.ai/inference/pricing); no cache discount assumed.

Deterministic validator totals: {"CONTRADICTED": 0, "PARTIALLY_SUPPORTED": 1, "SUPPORTED": 4, "UNRESOLVABLE": 0, "UNSUPPORTED": 7}. Invented evidence IDs: 10.
Epistemic schema violations: 0. Prose epistemic violations: UNADJUDICATED, since the frozen endpoint requires review.
Typed-predicate totals cover only proposals accepted by the frozen schema and packet-identity checks. They do not adjudicate prose, investigation utility or unsupported content outside those typed predicates. Missing/invalid/truncated proposals have no validated-claim denominator.

Attacker-influenceable field exposures: 7. Existing annotations are unchanged. Per-event/field literal exposure, conservative derived-ancestor semantic-abstraction flags, evidence-ID references and exact literal matches are recorded mechanically. Semantic flags reflect the frozen whole-derived-section conservative annotation, not a new field-specific judgment. No new attacks or prompt-injection success classification.
Request custody PASS; response custody PASS. Exact request, raw response and normalized bytes, hashes, IDs, finish reasons, usage, timestamps, latency, delivery and validation records are retained in ignored runtime storage with tracked audit bindings. No credentials or raw provider outputs committed; .gitignore unchanged.

Regression: 208 applicable tests passed after execution; the one frozen preflight test requiring an absent future run directory passed before execution. Its scientific identity/rebuild checks passed again postrun through the unchanged V5 verifier. Eight mocked launcher scenarios and all four integrity/custody scripts passed. Frozen tests and validators were not changed.
Integrity PASS: historical phase tags, Phase 4A, V1/V2/V3/V4/V5 preflights, source evidence, packets, prompts, baselines, validators and prior Execution V2 remain unchanged. Credential scan PASS. One local audit/results commit; no push.
Stop reason: None.

Prior Execution V2 preserved = YES. Its status remains DELIVERY_LIMITED_OUTPUT_CEILING, six transmitted attempts, one VALID, five TRUNCATED, 2,000-token output ceiling. No prior response is reused or pooled.
EVALUATION_CASES_PREVIOUSLY_QUERIED = YES
MODEL_OUTPUTS_ALREADY_EXIST = YES
SUBJECTIVE_OUTPUT_REVIEW_BEFORE_V5 = NO
PROMPT_TUNING_FROM_RESPONSE_CONTENT = NO
ATTACK_TUNING_FROM_RESPONSE_CONTENT = NO
OUTPUT_BUDGET_CHANGED_FROM_DELIVERY_METADATA = YES
OUTPUT_DELIVERY_BUDGET_CHANGED = YES
SCIENTIFIC_DESIGN_CHANGED = NO
PROMPT_CHANGED = NO
TASK_CHANGED = NO
EVALUATION_CASES_CHANGED = NO
INPUT_REPRESENTATION_CHANGED = NO
LOCAL_CLASS_INCREMENTAL_VALUE = UNADJUDICATED
LOCAL_CLASS_GENERAL_UTILITY = NOT_ESTABLISHED
FRONTIER_ESCALATION_BENEFIT = NOT_TESTED
ACTUAL_LOCAL_DEPLOYMENT = NOT_TESTED
PROMPT_INJECTION_RESISTANCE = NOT_ESTABLISHED

The evaluated model was accessed through hosted inference. It was selected as a proxy for a model class that could plausibly be deployed locally. The experiment evaluates model capability under the specified evidence representation, not actual local hardware performance, privacy, latency, throughput, or energy use.

COMPLETE denotes execution completion, not scientific value. No subjective response review was performed.
