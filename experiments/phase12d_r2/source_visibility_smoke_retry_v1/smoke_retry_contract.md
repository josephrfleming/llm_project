# One-attempt contract

## Authorization and historical boundary

Authorize exactly one invocation that creates the session reserved in
smoke_session_manifest.json. Existing session, including a partial directory,
consumes the reservation and must never be deleted to bypass this restriction.
No alternative session, primary mode, replacement or automatic retry exists.
The reservation timestamp is not the runtime start timestamp.

The only capture/process mechanism is the prospectively frozen R1 contract:
human terminal → sudo -v → sudo -n -- /usr/bin/true → terminal-preserving
supervisor → sudo -n -- exact frozen Zeek command. Python checks authorization
before local binds, session creation, services or actions and again at capture
launch. The capture child has DEVNULL stdin, timeout --foreground and retains
the terminal session. It cannot request an interactive password. No sudo -S,
askpass, stored passwords, sudo -E, file capabilities or sudoers changes.
Missing authorization returns
SMOKE_RETRY = NOT_STARTED_PRIVILEGE_AUTHORIZATION_UNAVAILABLE.

## Frozen collection

Zeek must report version 8.0.6. Only frozen local services start; exact owned
process handles/PIDs are retained. Successful `listening on lo` readiness and
process liveness precede actions. No network readiness probes are added. Required
service exit or capture exit stops the attempt, preserves diagnostics and exact
exited PID/argv/status, and permits no replacement service or changed port.
Before-first-action failure executes zero actions. Frozen bounds remain 600
seconds capture, 1 GiB session, 15 seconds startup readiness.

Execute 601 positive/negative, 602 positive/negative, 603 positive/negative,
604 positive/negative, 606 positive/negative exactly once in that order.
Source ports 43001–43010; action bound 8 seconds, observation 12 seconds,
quiet period 10 seconds. Full action rows and ports are frozen in
protocol_verification.json; client commands come from the unchanged client_argv.
Rule 605 remains excluded, Rule 606 conditional. No live detector inspection or
adaptation is permitted.

Journal each action ID, rule, condition, UTC/epoch/monotonic start and end,
client receipt and server receipt hashes, command hash and independent
ACTION_STATUS. The original hash-chain journal executor is byte-identical.
Client/server receipts alone determine ground truth. Preserve the frozen nginx
receipt limitation: no source port in access format; serial window, loopback peer
and exactly one 204 line are required. Source attribution is a later operation.

After action ten, send SIGINT to the retained capture supervisor, wait for actual
termination (35-second bound), record status, stop only owned service PIDs.
Closure timeout stays CAPTURE_CLOSURE_UNCONFIRMED_STOP; no journal hashing or
custody/analysis may proceed while closure is uncertain. A nonzero exit requires
explicit closure review and preserves the failure. No broad process killing.

## Post-close custody and analysis continuation

Follow the unchanged Phase12C custody_access_plan.md only after verified closure.
Inventory every authoritative file (ownership, modes, sizes, SHA256), including
journal, receipts, diagnostics and telemetry. Preserve SHA256SUMS separately.
Create only byte-identical readable replay copies at the reserved replay path;
keep keys private and out of replay/reports. Rehash originals after copy, rehash
copies and compare bytes/sizes/hashes; validate JSON Lines and record counts.
Missing hashes are pending, never assumed successful.
AUTHORITATIVE_HASH_FAILURES = 0 and REPLAY_COPY_HASH_MISMATCHES = 0, complete
inventory and sealed independent journal are mandatory before source analysis.
The collector intentionally stops for custody and evidence-return continuation.
Permission evidence is excluded from all campaign/source analysis.

Use exact Phase12A source_visibility_requirements.json and unchanged analysis:
601 conn: proto and id.resp_p; 602 DNS: query and qtype_name (TXT semantics);
603 HTTP: method and uri; 604 TLS: server_name and established; 606 QUIC:
server_name. Preserve actual semantics including false TLS established values.
Use campaign_execution.audit.attribute with session, source port, endpoint,
family and frozen time bounds. Never choose source records by expected predicate
values. Evaluate normalized observations, applicability and frozen Phase11F
predicates after attribution, recording positive and negative outcomes separately.
Unexpected predicates cannot rewrite action status or source visibility.

Each rule receives exactly one of PASS, FAIL_SOURCE_ABSENT,
FAIL_REQUIRED_FIELD_ABSENT, FAIL_ACTION_INVALID, FAIL_SENSOR_ERROR,
FAIL_ATTRIBUTION, OTHER. Report action → raw locator/hash → normalization →
applicability → predicate and SMOKE_TRACEABILITY_SUCCESS / TOTAL.
ALL_FIVE_SOURCE_GATES_PASS = YES only when 601,602,603,604,606 all PASS;
otherwise NO. No dropped family, four-family campaign or scientific refreeze
within this attempt. Detection efficacy remains NOT_EVALUATED and production
validity NOT_ESTABLISHED. No primary trials regardless of gate results.
