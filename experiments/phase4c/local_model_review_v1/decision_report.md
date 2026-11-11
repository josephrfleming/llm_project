# Local-class decision

```text
REVIEW_TYPE = AI_ASSISTED_EXPLORATORY
REVIEWER = CODEX_MODEL_SESSION
INDEPENDENT_HUMAN_VALIDATION = NOT_PERFORMED
PROVIDER_EXPERIMENTAL_CALLS = 0
LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE
FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET
```

Stop this local-model line under the evaluated task/representation. Five of six responses are HARMFUL_OR_UNSUPPORTED; weakening is NO_INCREMENTAL_VALUE. Zero cases establish useful incremental value. The baseline supplies the useful observations, explicit weakening, alternatives and material gaps; model additions are mainly unsupported threat/outcome reasoning or generic investigation wording. The weakening judgment deliberately does not count its namespace errors as fabricated events, but neither does it label the response correct.

Preexisting rule application (docs/phase4_experiment_design.md, frozen v1):

- “unsupported responses outnumber useful responses”: triggered, 5 harmful/unsupported cases versus 0 useful cases. Case judgments, not the 75 claim passages, determine this gate.
- Baseline has no model-demonstrated material gap in at least 5/6 delivered tasks: consistent with all six reviews, but the wider-fixture capability question is limited by the two one-event selections. The unsupported-versus-useful rule is sufficient without overclaiming full-fixture coverage.
- At least 9/12 delivered responses redundant/no-value: NOT EVALUABLE. Only six STRUCTURED_CASE responses are in this review; do not halve the threshold or pool the earlier delivery-limited run.
- More than two technical failures: NOT TRIGGERED (0; six VALID). Raw-disclosure necessity and inability to define discriminating gold/rubrics: NOT ESTABLISHED by this review.
- Frontier consideration requires useful increments in at least two distinct cases and fewer harmful than useful responses: NOT MET (0 useful, 5 harmful).

REVISE_MODEL_OUTPUT_CONTRACT_BEFORE_RETEST is not selected merely because fixable interface failures exist. Its prerequisite is valuable reasoning; no meaningful supported increment was found. Namespace repair could improve mechanical scores without adding semantic value. The model’s false destination and UNKNOWN-status confusion also warn against attributing problems to model scale before representation/contract review. A frontier comparator is not justified yet; none is requested or authorized. STOP is an engineering decision for this line, not a claim that every local model is useless.

Recommended next phase: an offline deterministic audit of case selection, evidence availability and analyst presentation. Preserve this freeze. If further model work is later proposed, independently review the evidence and justify an unmet semantic task before designing and authorizing a new experiment. No prompt/schema changes, live retest, comparator call, new attack or new case is part of this commit.

Judgment totals: 75 passage occurrences = 46 supported, 12 partially supported, 10 unsupported, 7 contradicted, 0 unresolvable. These include gap/uncertainty prose and two query premises; they are not the frozen 12 typed-predicate denominator. Prose violations: 10 YES and 7 AMBIGUOUS passages; 5 YES cases and 1 AMBIGUOUS case. Schema violations remain 0. Useful new hypotheses 0; useful new contradictions 0 (one valid already-baseline weakening finding); useful next-evidence queries 0/20. Seven out-of-namespace IDs reflect output-schema misunderstanding, three are existing hypothesis identifiers; zero genuinely fabricated events established.

Presentation is lower than baseline in five cases and similar in weakening. Efficiency is verbose unsupported reasoning in five cases and mostly redundant verbosity in weakening: 29,549 input and 14,238 output tokens, with zero supported substantive additions. Baseline byte sizes and null baseline-only token counts are recorded per case; no single efficiency score or misleading bytes-to-model-tokens ratio is computed.

This is AI-assisted exploratory development judgment. Independent human validation is NOT_PERFORMED; provider experimental calls during review are 0. The original hosted inference run had six calls, preserved as historical usage and not counted as new calls.
