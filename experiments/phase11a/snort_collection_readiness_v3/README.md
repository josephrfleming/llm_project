# Phase 11A — Snort collection readiness V3

COLLECTION_READINESS = READY_FOR_BENIGN_SNORT_CAPTURE

INITIAL_REAL_LAB_SENSOR = SNORT

Candidate mode = SNORT_ONLY

REAL_LAB_DATA = UNLABELED_BACKGROUND

Scope: REAL NETWORK-IDS ALERT INGESTION COMPATIBILITY. Snort alert_json is
alert/event telemetry, not Zeek full connection/DNS/TLS telemetry, Suricata EVE
multi-event telemetry, or endpoint process telemetry. An alert is a sensor
observation, not a maliciousness verdict. The project remains sensor-agnostic.

This revision supersedes V1's missing-sensor inventory and Suricata installation
recommendation. V1 artifacts and Phase-11 missing-input gate are preserved as
historical evidence. Existing Snort is installed and validated; retaining it
avoids unnecessary dependency conflicts. No package operation was attempted.

SURICATA_INSTALLATION_STATUS = BLOCKED_BY_EXISTING_SNORT_HYPERSCAN_STACK

Researcher-observed reason: AUR suricata requires vectorscan; vectorscan installs
libhs headers/libraries conflicting with hyperscan, which the explicitly installed
snort package requires. This is not a project failure. Do not replace packages,
remove Snort/Hyperscan, or install Suricata/Vectorscan. The dependency-conflict
observation is supplied evidence, not an installation experiment repeated here.

## Read-only host findings

Snort 3.10.2.0; DAQ 3.0.27; Hyperscan 5.4.2; libpcap 1.10.7.
Package revisions: snort 3.10.2.0-1, hyperscan 5.4.2-3, libdaq 3.0.27-1,
libpcap 1.10.7-1. Suricata and Vectorscan are absent. snort.service is disabled
and inactive. No Snort capture process was observed.

CONFIG_VALIDATION = PASS, 0 warnings. The user supplied a successful sudo -T
validation; this task independently reran unprivileged -T successfully and also
validated the frozen logger override with explicit passive pcap/no_promiscuous.
Only test mode ran. No interface acquisition or capture command ran.

Default `snort --daq-list` exposes no modules. Adding `--daq-dir /usr/lib/daq`
exposes package-owned pcap(v4), afpacket(v7), and bpf/dump/fst/gwlb/nfq/savefile/trace.
Retain that search path; do not use duplicate `/usr/local/lib/daq` modules.
Selected DAQ: pcap, passive. AFPacket availability does not justify switching;
minimal configuration change and reproducibility take priority over throughput.
The pcap module advertises `no_promiscuous`, included in the proposed command.
No inline.lua, -Q, NFQUEUE, packet dropping, firewall changes, or service mode.

JSON logger: logger::alert_json v0 static (researcher observation); installed
`snort --help-module alert_json` and the override -T confirm availability.
Every field in the frozen command is accepted by the installed build. No b64_data
or other payload field is requested. `file=true` writes `alert_json.txt` under -l.

`/etc/snort/snort.lua` includes `homenet.lua`, then `snort_defaults.lua`.
Exact HOME_NET in homenet.lua:
`HOME_NET = [[ 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 ]]`.
This covers 10.0.0.152 and the whole 10.0.0.0/24 network; it is broader than this
workstation subnet, consistent with an RFC1918 home-network definition.
EXTERNAL_NET is **unset (Lua nil)**, not `any` or `!$HOME_NET`.
The assignment in snort.lua is commented out; snort_defaults copies the nil value
into default_variables.nets, leaving no EXTERNAL_NET entry in ips.variables.nets.
A read-only --lua print during -T confirmed both values. No defaults are invented.

The loaded policy has 219 file_id rules, not the separate installed community
snort.rules. ips.enable_builtin_rules is commented out (default false). This is
a material coverage limitation: configuration validation is not proof of useful
network alert coverage. EXTERNAL_NET being absent does not invalidate the loaded
configuration or the bounded compatibility capture; loading detection rules that
reference it would require a separately reviewed configuration task. No config
or rule file was changed, and none is proposed for editing by this handoff.

CAPTURE_INTERFACE = enp34s0. Researcher-provided read-only evidence: UP,
10.0.0.152/24, default route via 10.0.0.1 dev enp34s0. This suffices to select the
ordinary workstation egress interface within the explicitly requested owned-host
scope. It does not establish visibility into the whole LAN, loopback traffic,
VPN tunnel interiors, or other hosts. lo is loopback, not the selected interface.
Recheck if routing/interface configuration changes before the manual session.

## Adapter and coverage

Previously unsupported; now a narrow offline Snort 3 alert_json adapter is
registered for `--source snort`, Security IR raw references/schemas, and the
existing import/manifest helper. Exact raw bytes and all unknown fields survive.
Synthetic tests validate mapping/custody and malformed-field rejection; actual
Snort records remain untested until a nonempty collection exists.

Source-reported `seconds` supplies the UTC observed timestamp at its reported
precision. The display `timestamp` is retained without guessing year/timezone or
adding fractional precision. If seconds is missing, normalized time is unknown.
iface supplies sensor-interface context; explicit --sensor remains attribution.
Addresses/ports map to src_ip/src_port/dst_ip/dst_port and scoped IP entities;
proto maps to network_protocol. rule/gid/sid/rev retain detector identity with
exact field provenance. No composite rule parsing or inferred missing IDs occurs.
action is sensor_action, never a containment command; msg/class/priority are
alert metadata. snort_reported_service is OBSERVED as the sensor's classification,
with explicit uncertainty about independently verified service identity.
flowstart_time and byte/packet counters are source-reported context, not a complete
flow reconstruction. Known malformed field types fail after raw preservation.
Unrecognized records remain unknown; no maliciousness or benignness is assigned.

Normal background traffic may generate few or zero alerts, especially with this
loaded policy. Zero alerts establishes neither network benignness nor Snort
failure. Preserve the result, times, status, and any exact files. If insufficient
for Phase 11, recommend a richer passive source later, likely Zeek; do not
manufacture attacks to create alerts. Zeek is not installed in this task.

See [manual handoff](manual_capture.md) for the exact unexecuted command and steps.
The old preparation script remains inert and is not the launch path. The activity
journal and privacy scanner are reused. Journal entries are validation context,
never sensor evidence. Raw logs/config snapshots/journals/manifests remain local;
no real telemetry is committed. No Phase-11 replay ran or input was fabricated.

PROVIDER_CALLS = 0

ATTACK_EXECUTION = 0

CONTAINMENT_ACTIONS = 0

STOP BEFORE CAPTURE.
