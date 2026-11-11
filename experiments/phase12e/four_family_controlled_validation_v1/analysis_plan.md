# Frozen offline analysis

The implementation reuses campaign_execution.audit.attribute,
campaign_preflight.protocol.classify, Phase11C native read_records/trace_raw,
Phase11D applicability and the unchanged Phase11F DetectionExecutor. No rule,
mapping, source-field meaning, threshold or attribution filter changes.

The independent journal is sealed before source ingestion. Reverify its chain, exact
commands, order, condition/port identity, client/server hashes, mechanical receipts,
clock agreement and labels. Keep five independent fields per action:
PLANNED_CONDITION, MECHANICAL_ACTION_STATUS, SOURCE_ATTRIBUTION_STATUS,
REQUIRED_FIELD_STATUS, PREDICATE_RESULT. No detector input determines an action label.
Capture interruption or custody disagreement stops analysis; preserve a failure report.

Validate every copied .log independently as strict JSON objects, reporting malformed
line numbers. PCAP is binary. Absent families are explicit; never synthesize empty logs.
Malformed or unnormalizable source input stops analysis with failure, not a favorable
conditional fraction. Retain executed counts in the independent ground-truth report.
For ordinary evaluable source with absent/inapplicable/unsupported/malformed detector
results, classify PIPELINE_EVALUATION_FAILED as evaluable discordance.

Use one logical new capture and all matching primary-family observations. Metadata-only
attribution uses session, family, start−2/end+12, loopback endpoints and reserved source
port. Never filter by destination-port predicate, query, URI, SNI, expected result or
actual rule result. Cross-trial assignments are ambiguous. Multiple observations for
one trial are all retained; contradictions remain visible. Required fields use presence
and non-null checks; false is present. No favorable observation selection.

Primary endpoint RULE_EXPECTATION_CONCORDANCE = concordant / evaluable, with explicit
counts. Positive trials require every primary observation MATCH; negative trials require
every observation NO_MATCH. Source absence, required-field absence, ambiguous attribution
and invalid mechanical actions remain explicit exclusions with original denominators.
Report original, replacement and combined tables separately. Original output retains
all 40 rows including unexecuted/unsealed rows; do not substitute replacements for them.
A start marker without a sealed receipt does not establish mechanical success; report
unsealed execution counts separately from the collector and never infer labels from logs.

Report at least planned/40; collector-executed originals/40; sealed originals; mechanically
valid actions; source-attributable actions; evaluable actions; concordant/evaluable;
concordant completed original-trial chains/40. Break down positive and negative outcomes
per family. Replacements have a reserved ceiling of 40, and report actual executed counts
separately. Combined counts do not replace the original 40-trial primary denominator.

Run natural/100, natural/250, reverse/500 and interleaved/1000 partitions through the
unchanged bounded DetectionExecutor. Compare canonical hashes for applicability, matches,
routing, graph/cases and source membership. All four share a single 2048 MiB RSS /
1200-second analysis budget; limits are not reset for each partition. Stream normalized
records through disk-backed inventories, then limit context retrieval to attributed
observations. Routing state and case membership are evidence links, not containment.

Trace each evaluable valid action through journal/receipt hashes, actual retrieved raw
bytes, authoritative/replay file hashes, normalized observation hash, applicability,
predicate, routing and case membership. Root-only authoritative bytes rely on the human
before/after inventory with independently rehashed replay; no duplicate privileged read.
Private source values and runtime databases remain ignored, outside committed reports.

An unqualified engineering PASS requires all 40 original completed chains concordant,
all planned valid original source paths available, complete provenance and partition
equivalence. Missingness or an invalid original prevents unqualified PASS even when
conditional concordance or a replacement is successful. Infrastructure/analysis resource
failure is an explicit failure, never an unevaluated success. No required INVESTIGATE
case count, threshold tuning, confidence interval, precision/recall/F1 or efficacy claim.

Future analysis command (unprivileged, only after successful custody):
`.venv/bin/python -m scripts.phase12e.analyze --closed-session AUTHORIZED_PROTOCOL_HASH`
Run from the repository with `PYTHONPATH=.:src` and `PYTHONDONTWRITEBYTECODE=1`.
The exact output reservation is runtime/analysis-v1 under the campaign's build directory;
it refuses overwrite and records analysis failure separately if a bound is exceeded.
