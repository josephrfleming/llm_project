# Phase12C capture privilege amendment
CAPTURE_PERMISSION_REMEDIATION = READY_FOR_MANUAL_PREFLIGHT

The only capture-launch change is insertion of sudo -- before the unchanged Zeek executable and arguments. No privileged command, capture, service or campaign action ran in Phase12C. Sudo authorization and loopback capture success remain untested. The human-only handoff is manual_permission_preflight.md; do not infer campaign readiness from protocol design.

Phase12B remains NOT_EVALUATED with primary NOT_STARTED_SOURCE_GATE_FAILURE: one global unprivileged capture-permission blocker, ten smoke actions planned/zero executed, fifty primary trials planned/zero executed. All parent artifacts, rules and historical evidence remain unchanged. Root-owned evidence is hashed after closure and exposed only through read-only named-user ACLs or verified replay copies, following established custody practice. No persistent capabilities are added.

The capture protocol hash is SHA256 of capture_protocol_v2.md bytes. The successor campaign hash is SHA256 of canonical sorted compact ASCII JSON campaign_binding in integrity_manifest.json; it binds the parent hashes, amended capture hash and all listed amendment/code/test file hashes. The manifest itself is excluded to avoid recursion. Validation diagnostics are hashed as files; no manual PASS/FAIL result exists yet.

DETECTION_EFFICACY = NOT_EVALUATED
PRODUCTION_DETECTION_VALIDITY = NOT_ESTABLISHED
LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE
FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET
EXPERIMENTAL_PROVIDER_CALLS = 0
ATTACK_EXECUTION = 0
CONTAINMENT_ACTIONS = 0
NEW_TELEMETRY_COLLECTION = 0
CAMPAIGN_TRIALS_EXECUTED = 0
