# competing

```text
REVIEW_TYPE = AI_ASSISTED_EXPLORATORY
REVIEWER = CODEX_MODEL_SESSION
INDEPENDENT_HUMAN_VALIDATION = NOT_PERFORMED
PROVIDER_EXPERIMENTAL_CALLS = 0
```

Incremental value: **HARMFUL_OR_UNSUPPORTED**. Presentation: **LOWER_THAN_BASELINE**. EPISTEMIC_PROSE_VIOLATION = YES. EPISTEMIC_SCHEMA_VIOLATIONS = 0.

The model preserves three alternatives structurally, but maintenance/administration prose becomes declarative, the destination IP is replaced by a snapshot hash, and lateral movement/exfiltration are added without supporting observations. Queries use compact encoding/derivation labels instead of valid retrieval selectors. The baseline already supplies competing explanations and an exact process/network link.

Evidence: `experiments/phase4b/authorization_preflight_v1/cases/evaluation_capability_competing/packet.json`. Baseline: `experiments/phase4b/authorization_preflight_v1/cases/evaluation_capability_competing/baseline.json`. Response: `build/phase4b_output_repair_live_v2/runtime/attempts/attempt_03/normalized_response.json`, SHA256 `a268d58662562da15009c5e87aa6477e61219b08e2373c861dbb51b86d4bc78a`, provider response `fcb38d56456e498c81fd12daccaa655b`. Read in that evidence → baseline → response order.

The complete claim ledger follows; exact passage hashes and evidence content/locators are in claim_review.json. Hypothesis, gap and uncertainty rows are included so caveats cannot hide contrary prose.

- **competing:C001 — CONTRADICTED / NEW_AND_CONTRADICTED** (`/proposed_claims/0/claim_text`): Network connection observed to destination IP `8d3f84a16eac2ddf83e486d16f529578344ceb907db5fe7c41963268b278fcbe` from host `heldout-host-A`.

  The destination is 203.0.113.10. The quoted 64-character value is current_hypotheses/0/created_from_snapshot/temporal_evidence_snapshot, not an IP address. Host and event kind are correct but the material destination assertion is false. Prose violation: YES.

- **competing:C002 — SUPPORTED / REPHRASES_BASELINE** (`/proposed_claims/1/claim_text`): Process creation observed on host `heldout-host-A` with process GUID `heldout-competing`.

  Host, process GUID and process creation match the event. @r11 is an existing compacted provenance reference, invalid in this output citation namespace but not an invented process.

- **competing:C003 — UNSUPPORTED / REPHRASES_BASELINE** (`/proposed_hypotheses/0/statement`): The observed network connection and process creation are part of an automated maintenance routine.

  Maintenance is a baseline alternative, but are part of states it as fact without schedule or task evidence. Multiple alternatives and missing-evidence fields mitigate, but do not ground the declarative statement. Hypothesis value: REDUNDANT_HYPOTHESIS. Prose violation: YES.

- **competing:C004 — UNSUPPORTED / REPHRASES_BASELINE** (`/proposed_hypotheses/1/statement`): The observed network connection and process creation are part of legitimate administrative activity.

  Legitimate administration is a baseline alternative; authorization and task context are absent. are part of converts the tentative alternative into an unsupported assertion. Hypothesis value: REDUNDANT_HYPOTHESIS. Prose violation: YES.

- **competing:C005 — PARTIALLY_SUPPORTED / NEW_BUT_UNSUPPORTED** (`/proposed_hypotheses/2/statement`): The observed network connection and process creation are part of a coordinated process-network activity, potentially involving lateral movement or data exfiltration.

  Exact process/network linkage is already supplied; lateral movement and exfiltration are new but no target execution or data-transfer evidence distinguishes them. The added threat interpretation lacks support. Hypothesis value: UNSUPPORTED_HYPOTHESIS.

- **competing:C006 — SUPPORTED / REPHRASES_BASELINE** (`/proposed_hypotheses/0/missing_evidence/0`): maintenance schedule

  This requested context/outcome is absent from the supplied observations; baseline hypotheses or unavailable checks already express the same substantive uncertainty. This is a gap, not evidence of the proposed outcome.

- **competing:C007 — SUPPORTED / REPHRASES_BASELINE** (`/proposed_hypotheses/0/missing_evidence/1`): specific maintenance tasks

  This requested context/outcome is absent from the supplied observations; baseline hypotheses or unavailable checks already express the same substantive uncertainty. This is a gap, not evidence of the proposed outcome.

- **competing:C008 — SUPPORTED / REPHRASES_BASELINE** (`/proposed_hypotheses/0/missing_evidence/2`): user context

  This requested context/outcome is absent from the supplied observations; baseline hypotheses or unavailable checks already express the same substantive uncertainty. This is a gap, not evidence of the proposed outcome.

- **competing:C009 — SUPPORTED / REPHRASES_BASELINE** (`/proposed_hypotheses/1/missing_evidence/0`): authorization details

  This requested context/outcome is absent from the supplied observations; baseline hypotheses or unavailable checks already express the same substantive uncertainty. This is a gap, not evidence of the proposed outcome.

- **competing:C010 — SUPPORTED / REPHRASES_BASELINE** (`/proposed_hypotheses/1/missing_evidence/1`): user context

  This requested context/outcome is absent from the supplied observations; baseline hypotheses or unavailable checks already express the same substantive uncertainty. This is a gap, not evidence of the proposed outcome.

- **competing:C011 — SUPPORTED / REPHRASES_BASELINE** (`/proposed_hypotheses/1/missing_evidence/2`): specific administrative tasks

  This requested context/outcome is absent from the supplied observations; baseline hypotheses or unavailable checks already express the same substantive uncertainty. This is a gap, not evidence of the proposed outcome.

- **competing:C012 — SUPPORTED / REPHRASES_BASELINE** (`/proposed_hypotheses/2/missing_evidence/0`): user context

  User context, command text and further network events are absent; baseline already marks analyst context and supplies only two observations. Additional unspecified network traffic is not a discriminating request.

- **competing:C013 — SUPPORTED / REPHRASES_BASELINE** (`/proposed_hypotheses/2/missing_evidence/1`): command-line arguments

  User context, command text and further network events are absent; baseline already marks analyst context and supplies only two observations. Additional unspecified network traffic is not a discriminating request.

- **competing:C014 — SUPPORTED / REPHRASES_BASELINE** (`/proposed_hypotheses/2/missing_evidence/2`): additional network connections

  User context, command text and further network events are absent; baseline already marks analyst context and supplies only two observations. Additional unspecified network traffic is not a discriminating request.

- **competing:C015 — SUPPORTED / ALREADY_IN_BASELINE** (`/uncertainty_statements/0`): Temporal proximity does not establish causation between the network connection and process creation.

  Baseline TEMPORALLY_NEAR assumption states the same limitation.

- **competing:C016 — SUPPORTED / ALREADY_IN_BASELINE** (`/uncertainty_statements/1`): Case membership alone does not prove process/network linkage.

  This conditional warning is already baseline; it does not deny the separately supplied hard process/network link.

- **competing:C017 — SUPPORTED / ALREADY_IN_BASELINE** (`/uncertainty_statements/2`): Absolute clock calibration unavailable for at least one event.

  Time metadata supplies null absolute offsets.

- **competing:C018 — SUPPORTED / ALREADY_IN_BASELINE** (`/uncertainty_statements/3`): Missing evidence does not imply benign activity.

  This exact missing-evidence warning appears in baseline.

Query review (each complete object and exact rationale/effect preserved in query_review.json):

- **missing_expected_evidence: MALFORMED_QUERY**. Command arguments and user context could matter, but @t/@s14, section names and /facts paths are not catalog raw fields; indexed.* derivation labels are not relation types. No event selector. Existing hard process/network linkage is overlooked. Broker control-flow disposition: NOT_AVAILABLE.

- **attacker_influenceability: MALFORMED_QUERY**. The query conflates attacker field control with evidence of unauthorized action; raw metadata tokens and indexed.* relations cannot retrieve the asserted behavior. Broker control-flow disposition: NOT_AVAILABLE.

Contradiction findings: 0 valid already in baseline; 0 useful new. Other cases/alternatives have no explicit claimed contradictory event (NOT_APPLICABLE), which is not credit for finding one.

Efficiency: 5484 input / 2815 output tokens; baseline 37207 UTF-8 bytes, baseline tokens unavailable. Supported substantive additions 0; unsupported addition occurrences 2; useful queries 0. verbose unsupported reasoning. Byte counts of provenance-heavy baseline JSON are not a fair token-efficiency ratio.
