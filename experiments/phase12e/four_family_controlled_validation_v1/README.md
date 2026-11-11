# Phase12E four-family controlled pipeline validation V1

PREPARATION ONLY. READY_FOR_SEPARATELY_AUTHORIZED_HUMAN_EXECUTION after the recorded
preparation validations. All future results remain NOT_EXECUTED. No capture, service,
smoke, primary action, experimental provider call, attack or containment occurred here.

The original five-family smoke remains FAIL, including invalid Rule-606 actions.
This separate campaign selects 601/602/603/604 using prior development smoke evidence:
FAMILY_SELECTION_INFORMED_BY_PRIOR_SMOKE=YES. Exclude 605's ineligible source condition
and 606's unresolved mechanical failure without deleting historical rules or results.

Forty fresh primary trials, 20 positive / 20 near-negative. Keep the old recipes, ports,
per-action timing and relative randomized order. trial_manifest.json contains the
old-to-new crosswalk; trial_order.json is a stable subset of the old order. At most
one predeclared mechanical replacement per original (40 maximum), immediately after
that original's quiet period, never selected from source/detector outcomes.

Capture: retain the primary 3600-second graceful cap, 30-second forced-kill grace and
1 GiB session-byte threshold. Conservative maximum schedule:
30+1+15 + 80×(8+4+12+10+1) +35+28+15 = 2924 seconds, leaving 676 seconds margin.
The 600-second smoke cap is not used. Offline analysis: 2048 MiB RSS and 1200 seconds
shared across all stages and four partitions, separately from capture time.

The single future human entry point is scripts/phase12e/manual_campaign.sh. It takes
a separately authorized protocol hash and refuses changed inputs, expired privilege,
conflicting ports, existing reservations or unconfirmed readiness. It reuses the
validated terminal-preserving sudo path and integrates post-close custody through a
new session-specific helper. No execution is authorized by this preparation commit.
See manual_execution.md and custody_plan.md for the execution and continuation commands.

Protocol identity is SHA256 of the canonical sorted integrity-manifest file map.
The manifest binds every protocol artifact, code/test identity, historical baseline,
frozen rules/mappings/attribution/routing dependencies and unchanged sensor/service
configuration. Its own digest field is excluded to avoid self-reference. The human
pins the reported hash; changing any frozen input requires a successor review/freeze.

See protocol_delta.json for every prospective delta and analysis_plan.md for independent
mechanical/source/predicate layers, original/replacement denominators, traceability,
partition equivalence and failure criteria. No detection efficacy or production validity
is established. Raw telemetry and runtime artifacts must never enter this directory.
