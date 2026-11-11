# Phase 12D-R2 source-visibility smoke retry V1

SMOKE_RETRY = READY_FOR_HUMAN_EXECUTION
SOURCE_VISIBILITY_SMOKE_GATE = NOT_EVALUATED

Exactly one successor attempt is authorized by the researcher after the repaired
permission preflight PASS. No traffic or capture was executed during preparation.
Run only the command in manual_smoke_retry.md from a human terminal.

The failed smoke and successful incidental permission sessions remain historical,
unmodified evidence. Neither is smoke evidence for this authorization. Readable
permission files were hashed; two privileged reads remain pending and do not gate
smoke authorization. The reported PASS also matches the readable runtime result.

All baseline tracked files are frozen in protocol_verification.json. No rules,
mappings, action commands/order/ports/timing, services, source requirements,
primary order/manifest/endpoint or analysis logic changed. Rule 605 is excluded;
606 remains conditional and is required for the all-five gate.

The R2 helper preserves the R1 action executor, service startup and repaired
capture path. R2 adds one fixed session reservation, evidence classification,
precise privilege-unavailable reporting, exited-process details and a closure
hash guard. Runtime evidence must be added as successor artifacts, never written
back over historical files or these initial authorization records.

Governance:

- DETECTION_EFFICACY = NOT_EVALUATED
- PRODUCTION_DETECTION_VALIDITY = NOT_ESTABLISHED
- LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE
- FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET
- EXPERIMENTAL_PROVIDER_CALLS = 0
- ATTACK_EXECUTION = 0
- CONTAINMENT_ACTIONS = 0
- SMOKE_ACTIONS_EXECUTED = 0
- CAMPAIGN_TRIALS_EXECUTED = 0
- PRIMARY_CAMPAIGN_TRIALS_EXECUTED = 0

ALL_FIVE_SOURCE_GATES_PASS = NO (not evaluated; no failure inferred).
SMOKE_TRACEABILITY_SUCCESS / TOTAL = NOT_EVALUATED (10 planned actions).
Primary campaign execution requires separate Phase 12E authorization even if all
five source gates eventually pass. Automatic retries and replacements: NONE.
