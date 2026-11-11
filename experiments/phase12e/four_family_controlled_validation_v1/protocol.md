# Phase12E four-family controlled pipeline validation V1

This is a new prospective campaign, not a corrected outcome for Phase12D-R2.
The original five-family smoke remains FAIL; its all-five gate and unused 50-trial
manifest are unchanged and blocked. Rule 606 remains ACTION_FAILED for both
smoke actions: curl connection timeout, emitted QUIC/SNI, no responder packets,
no qualifying server receipt, underlying server/handshake failure unresolved.

FAMILY_SELECTION_INFORMED_BY_PRIOR_SMOKE = YES. Development evidence selected
601/conn, 602/DNS, 603/HTTP and 604/TLS. This selection is not blind and does not
establish generalization. Exclude 605 (previously ineligible source) and 606
(unresolved mechanical execution). Keep every rule in the historical ruleset.

## Superseded requirements, only in this successor

Replace the old all-five prerequisite with the four-family eligibility contract
in campaign_manifest.json, based on the completed successful 601–604 source pairs.
The old 50-entry population becomes a new 40-entry population. Replace campaign,
session, replay, output and trial identities through the explicit crosswalk. Replace
the smoke-only launcher with the prepared primary launcher and conditional mechanical
replacement schedule. No privilege preflight, source smoke or QUIC repair is repeated.
The original primary 3600-second capture bound is retained after explicit calculation;
the smoke 600-second bound does not apply. Integrate the versioned post-close custody
copy path without changing any authoritative evidence. No other scientific criterion,
source field, rule, mapping, attribution logic or routing threshold is amended.

## Trial population and schedule

Exactly 40 original primary trials: five positive and five near-negative repetitions
for each of 601–604, totaling 20/20. The successor IDs are 12E-V1-*; the old-to-new
crosswalk retains all original action recipes, source ports, replacement ports and
relative randomized order. Derivation is a stable filter of the original 50-entry
order, then an identity rename, not sorting by new IDs or searching a new seed.
Campaign version and the single fresh reserved session bind every journal entry.
Only fresh future capture evidence belongs to these trials; no prior permission,
smoke, background or offline replay may increase their count.

Each action has the original 8-second bound, 12-second observation allowance,
10-second quiet period, separate client process, UTC and monotonic markers and
independent receipts. Attribution uses the unchanged start−2 through end+12 window,
unique source port, loopback endpoints, capture and family. The helper generates
client argv through the frozen smoke recipe builder using the matching condition,
then substitutes only the retained primary/replacement source port. No predicate
field is used to select source observations.

## Replacements

At most one replacement per original, total ceiling 40 and total action ceiling 80.
Only CLIENT_ACTION_FAILED, SERVER_UNAVAILABLE or JOURNAL_FAILURE derived from a
sealed independent receipt permits it. In this version the choice is deterministic:
perform that one reserved replacement if infrastructure remains healthy. Its slot is
immediately after the original's observation and quiet periods; apply the same
observation/quiet periods after the replacement, then resume the next original.
Keep every failed original and use its reserved successor -R1 ID and old 420xx port.
No second replacement; no service restart, capture restart or whole-run retry.
Capture/service failures, missing journal writes or unknown execution stop the run.
An unfavorable predicate, missing source/field, or ambiguous attribution never permits
replacement. Predicate analysis occurs only after closure and independent sealing.

## Configuration and execution boundary

Reuse original campaign.zeek, the exact capture filter, nginx.conf, lab_io.py,
certificate command and client semantics. The unchanged nginx configuration retains
its unused QUIC loopback listener and certificate SANs; the unchanged sensor overlay
retains QUIC support. This is intentional configuration preservation, not a QUIC trial
or repair. No 605/606 action is scheduled. Services remain unprivileged and local.
Required Zeek version remains 8.0.6; tools and installed sensor scripts are hash-bound.

Preparation authorizes no execution. A future human must have separate authorization
for the reported protocol hash, pass it explicitly, and confirm execution in a real
terminal. Hash verification precedes sudo authentication. The launcher checks sudo -n
before any bind/reservation/service and again at capture launch. The timeout supervisor
retains the terminal session, uses --foreground, and launches sudo -n Zeek with DEVNULL
stdin. Human sudo -v is the only authentication mechanism. Only retained owned PIDs
are signaled; capture closure uses SIGINT and a 35-second confirmation wait.

Future pretraffic checks verify tool/config hashes, reserved local service and all 80
client ports, fresh private writable paths, sensor readiness and child liveness. No
network readiness probes are sent. Existing or partial reservations refuse overwrite.
A one-second storage/liveness monitor and finite time limits stop and preserve failures.
Human authentication delays precede capture; limits never grow during execution.

## Interpretation

RULE_EXPECTATION_CONCORDANCE measures prospective benign source-to-predicate pipeline
repeatability. It is not attack-detection accuracy, production validity, ATT&CK efficacy,
a population false-positive rate or generalization. DETECTION_EFFICACY=NOT_EVALUATED;
PRODUCTION_DETECTION_VALIDITY=NOT_ESTABLISHED. No provider, attack or containment action
belongs to this campaign. See analysis_plan.md for preserved endpoint denominators.
