# Phase 4B input-budget revision V2 validation

CHANGE CLASS: EVIDENCE-FIRST SOC PHASE 4B INPUT-BUDGET REVISION V2

Previous HEAD: `406420f7a168f55f270bcb99f6b6e6f08a758d7b`.
Branch: `phase4b/local-model-pilot`.

Result: **BLOCKED_INPUT_CEILING_AFTER_LOSSLESS_COMPACTION**. No V2 experiment manifest or live authorization was created. One local design-revision commit; no push.

The [full diagnosis](../experiments/phase4b/input_budget_revision_v2/report.md) includes the twelve original requests sorted by total reserved context, full graph case IDs, component counts, category attribution, RAW feasibility, compacted counts, and structured/raw ratios. [diagnosis.json](../experiments/phase4b/input_budget_revision_v2/diagnosis.json) contains exact offline counts, explicitly labeled estimates, all prospective metrics and all 60 development/evaluation retention checks. [policy.json](../experiments/phase4b/input_budget_revision_v2/policy.json) freezes STRUCTURED_PACKET_COMPACTION_POLICY_V1. The diagnostic index and its SHA256 are preservation artifacts, not a substitute experiment manifest or authorization hash.

Original complete serialized request token counts exceed 12k in **3 structured / 3 raw** cases: classification **B. STRUCTURED_AND_RAW_OVER_BUDGET**. Counts including the identical conservative allowance are **3 structured / 5 raw**. Original serialized token ranges: structured **6,609–48,300**, raw **7,313–51,804**. All counts use the same pinned model tokenizer as V1. Exact provider internal prompt construction is unavailable offline; these are not asserted to equal provider billing.

The new lossless policy reduces compacted serialized requests to **3,716–11,016** tokens. With 20% plus 512 tokens of safety allowance, reserved compacted input is **4,972–13,732**. Five evaluation cases pass; clear_sequence fails. The margin is applied uniformly and was not reduced to fit the largest request. It is an engineering allowance, not a mathematically certified provider bound. The architectural input ceiling remains **12,000**, output ceiling **2,000**.

The contingent design is deterministic baseline versus MINISTRAL_8B_STRUCTURED_CASE, six attempts maximum, but it is not feasible under this policy and counting rule. Conditional maximum cost is **$0.0126**, assuming all six requests fit and $0.15/M input/output rates. Dollar ceiling remains **$1.00**; authorized attempts remain **0**. The V2 budget guard rejects the actual six-request set. The original V1 transport remains blocked. No live executor or new inference entry point was added.

Validation:

- **165 tests passed**, with 167 existing pySigma/pyparsing deprecation warnings. Historical regressions: none.
- V1 manifest SHA256 remains `ff06885f32f537a15a54d9b842601b5a8fca0fb3f1b4b0c85d70fca2c95cec61`; V1 report, all V1 artifacts and implementation, original tracked files, Phase-4A fixtures/design/endpoints, all six deterministic baselines, and all four historical tags remain unchanged.
- The V1 planning manifest and original token diagnosis reproduce identically. V2 diagnostic/policy artifacts rebuild byte-identically. No V2 experiment manifest exists.
- All 60 catalogued capability and attack/control development/evaluation packets use the same policy and round-trip to byte-identical canonical originals. Every fact's provenance/raw-record chain is checked against source bytes. No held-out case has a recorded model query; no model outputs were examined.
- Tests cover arbitrary JSON, duplicate occurrence retention, escaped encoding markers, Unicode, scalar types, cyclic/invalid references, token margin arithmetic, attribution totals, density/ratio calculations, and fail-closed input/attempt/dollar bounds. Network sockets are blocked in V2 tests; no provider transport is used.
- Public provider documentation was read only to verify pricing/context metadata. The provider documents 256k context; that does not change the project's 12k architectural evidence budget. The RAW result is an architectural sizing observation, not model accuracy, a demonstrated security improvement, or local hardware performance.

EXPERIMENTAL_PROVIDER_CALLS = 0

PHASE_4B_LIVE_AUTHORIZATION = NOT_YET_GRANTED

AUTHORIZED = NO
