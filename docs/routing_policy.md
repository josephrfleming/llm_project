# Routing policy 2.0.0

`RoutingPolicy` is versioned, immutable at the model level, validated, and serialized in every run. Its hash also binds the native engine source. Changes to parameters or code change candidate identity. The default policy is named `fixture-policy/2.0.0`; it is intended for engineering fixtures, not operational prioritization calibration.

| Component | Default score | Meaning |
|---|---|---|
| rule_signal | 5 when any rule matches | Exact supported Sigma condition or event_count |
| sensor_severity | 5 high, 1 other valid alert severity | Read-only sensor declaration |
| rarity_signal | 1 rare/first-seen, 0 common or insufficient history | Descriptive local counts |
| relation_signal | 2 when a bounded native relationship exists | Deterministic temporal context |
| evidence_quality | 0 | Separate completeness gate, not a probability penalty |
| disagreement_signal | 3 when an explicit conflict exists | Conflicting evidence merits review |

Each component is the **maximum**, not sum, of its signals' weights. Store all signals even when they do not increase the score. Overall priority is the sum of the six components. This prevents repeated rules or relationships from inflating the same component without bound. Scores are heuristic priorities, never calibrated probabilities.

Routing precedence:

1. Any required-evidence uncertainty → INSUFFICIENT_EVIDENCE. Preserve positive signals and their priority; do not allow missing data to produce IGNORE.
2. Complete evidence and priority ≥ 5 → INVESTIGATE.
3. Complete evidence and positive priority below 5 → RETAIN.
4. Complete evidence and zero priority → IGNORE under this limited policy. Raw evidence stays stored.

There is no RESPOND state. Case handoff consumes only INVESTIGATE candidates. Missing history does not by itself block routing because prevalence is optional context; missing required event/rule evidence does.

## Descriptive rarity

Supported features are executable on host, destination within sensor, parent/child executable pair on host, user on host, and destination port on host. Compare exact values in explicitly supplied history with the same sensor/event type and, except destinations, the same host entity. Only history strictly earlier than the focal event and with complete feature values contributes. This is prevalence among eligible observations, not a count of all underlying real-world activity. Events with unusable timestamps cannot support rarity.

The default minimum is 20 eligible history events per feature. Below that, report INSUFFICIENT_HISTORY with integer count/population and zero weight. Above the minimum, zero matching prior observations means FIRST_SEEN; one means RARE; more means LOW descriptive rarity. Store all eligible supporting history IDs. No fraction is presented as a probability, and no model is trained. Fresh observations in the same batch do not automatically become rarity history.

## Severity and disagreement

Phase-1 normalization remains unchanged. A separate versioned native severity binding reads the already-preserved raw object: Suricata `/alert/severity` integer 1..3 (1 is high), Wazuh `/rule/level` integer 0..16 (12..16 is high). Other valid levels receive 1. Missing, unsupported, or malformed alert severity blocks complete routing. Signal value records the source path; signal provenance resolves the exact raw record. These mappings are fixture policy choices.

Disagreement is explicit: Sigma MATCH with any eligible rarity LOW; high sensor severity with no rule match or native relationship; or no rule match with a native relationship when all rule evaluations are definite NO_MATCH. Store the conflict text and contributing signals. Disagreement does not assert maliciousness. Its weight can move relationship context to INVESTIGATE, while the completeness gate still takes precedence.

The default temporal window is 60 seconds and repeated-executable threshold is 3. Both are configurable. Signal IDs include derivation details and versions; policy JSON is preserved for replay. This phase deliberately has no learned weights, LLM explanations, detection-accuracy metric, or autonomous action.
