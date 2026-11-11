# Phase12B: smoke-gated execution attempt

CONTROLLED_LABELED_CAMPAIGN = NOT_EVALUATED
PRIMARY_CAMPAIGN = NOT_STARTED_SOURCE_GATE_FAILURE

All required frozen hashes and the randomized order passed verification. The loopback libpcap open/close capability probe failed with result -8 (permission denied), both in the sandbox and after approved execution outside it. No packets were read. Zeek has no file capabilities or setuid bit. The frozen capture protocol requires stopping if capture privilege is unavailable; no privileges, accounts, firewall, services, rules, mappings or protocol files were changed.

Smoke: 10 planned, 0 executed. Primary: 50 planned, 0 executed. No services, capture sessions, raw files, replay copies, or action journals were created. All five gates have blocking FAIL_SENSOR_ERROR status, with source_semantics_evaluated=false. This is one global prerequisite failure, not five empirical protocol failures. Rule605 remains excluded; QUIC remains conditional and untested.

No concordance, routing, traceability, primary partition-invariance or campaign performance result exists. Empty denominators are null/NOT_EVALUATED, never 0% or 100%. Synthetic offline regression outcomes are not campaign observations.

The added audit code preserves Phase12A analysis: sufficient raw evidence plus a failed detector stage is an evaluable discordance, not a denominator exclusion. No primary analysis was applied in this attempt. Tests cover frozen hashes/order, all-five gating, eligibility, independent labels, inclusive attribution windows, replacements, concordance, byte traceability and synthetic bounded partition invariance.

Next direction: OTHER — resolve authorized loopback capture access before a separately authorized attempt. This result does not justify changing a source predicate or sensor behavior. The existing frozen stop was obeyed; campaign execution was not improvised using elevated privileges.

DETECTION_EFFICACY = NOT_ESTABLISHED_BEYOND_CONTROLLED_TEST_CONDITIONS
PRODUCTION_DETECTION_VALIDITY = NOT_ESTABLISHED
LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE
FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET
EXPERIMENTAL_PROVIDER_CALLS = 0
ATTACK_EXECUTION = 0
CONTAINMENT_ACTIONS = 0
NEW_TELEMETRY_COLLECTION = 0
CAMPAIGN_TRIALS_EXECUTED = 0
