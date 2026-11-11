# Phase 11A — lab telemetry collection readiness V1

COLLECTION_READINESS = REQUIRES_SENSOR_INSTALLATION

The required branch is `phase11a/lab-telemetry-collection`; starting HEAD is
`f5a336e6d1480e4b66a55ae27c8c48ad80977673`. One local setup commit, no push.
No supported sensor or usable saved input was found. Auditd 4.2.1-1 is installed,
disabled and inactive; its ENRICHED text format has no existing source adapter.
No sensors were installed, configured, started or stopped. No capture or replay ran.

Recommended minimum after researcher-managed installation: **SURICATA_ONLY**,
20 minutes, IDS observation only. This is a proposed future source, not an available
source. Do not install two stacks for this gate. Prefer SURICATA_PLUS_ZEEK only if
both are subsequently already installed and share a confirmed controlled interface.

`lo` is host loopback; `enp34s0` is UP physical PCI Ethernet. No lab bridge or VM
interface was observed. No interface was selected; Ethernet link presence does not
establish control of its network. No usable endpoint source is available.

The next researcher action is to review/install one supported sensor using the
Arch recommendations in collection_plan.md, then repeat configuration and owned
interface readiness checks. **Do not launch capture yet.** The capture script is a
preparation-only gate, not an operational capture implementation. Implement and
validate the sensor-specific launch only after installation/configuration inspection.

The collection tree and work/capture directories are gitignored under `data/` and
mode 0700. New helper-created copies/manifests are mode 0600. No raw telemetry is
tracked. Scanner results are local; no findings is not proof of absence of secrets.

LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE

FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET

PROVIDER_CALLS = 0

ATTACK_EXECUTION = 0

CONTAINMENT_ACTIONS = 0

REAL_LAB_INPUT_STATUS remains MISSING. The future initial label is
UNLABELED_BACKGROUND, or BENIGN_ACTIVITY_LOGGED with a contemporaneous journal;
neither establishes verified benignness. Historical regression fixtures remain
engineering tests, never substitute real input. See integrity_manifest.json for
preservation and validation evidence. Its hash inventory excludes itself to avoid
self-reference; the resulting commit ID is reported outside the committed artifact.
