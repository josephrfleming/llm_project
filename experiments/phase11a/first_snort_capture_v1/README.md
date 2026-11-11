# Phase 11A — first real Snort capture accounting V4

SNORT_CAPTURE_STATUS = CAPTURE_SUCCESSFUL  
SNORT_ALERT_RECORDS = 0  
REAL_LAB_REPLAY_INPUT = INSUFFICIENT  
RECOMMENDED_NEXT_PASSIVE_SOURCE = ADD_ZEEK_PASSIVE_TELEMETRY

The completed session is `data/lab_capture/20260908T214456-0500/`.
The user reports approximately 22m23s of passive pcap acquisition on `enp34s0`
with Snort 3.10.2.0: 148166 packets received and analyzed, 111559604 bytes,
757 stream flows, 758 AppID sessions, 479 TCP sessions and 266 UDP sessions.
The existing `snort/alert_json.txt` is independently observed as zero bytes.
No attacks were executed during capture (user report).

The capture ran under sudo with restrictive permissions. The raw file is
`nobody:nobody`, mode `0600`, inside `whitehat:whitehat` mode `0700` directories.
Initial user-level wc/sha256 reads returned Permission denied; both failures were
reproduced here. This is a file-ownership/custody issue, not a capture failure.
Ownership, mode and raw bytes remain unchanged.

Saved raw SHA256: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
This value comes from the existing SHA256SUMS and agrees with the observed empty
size. Direct rehashing was blocked: noninteractive sudo requires a password.
This audit does not claim an independent privileged content read.

Read [capture_manifest.json](capture_manifest.json) for custody, configuration,
timing and evidence provenance; [capture_statistics.json](capture_statistics.json)
for counters; [zero_alert_assessment.md](zero_alert_assessment.md) for interpretation;
and [sensor_scope_decision.md](sensor_scope_decision.md) for the next passive source.
[integrity_manifest.json](integrity_manifest.json) hashes the five derivative files
and identifies the existing source evidence. It excludes its own hash.

The codec discard numeric value and full shutdown transcript are unavailable in
the located session and supplied summary. The counter is explicitly unknown,
never zero-filled or interpreted as network packet loss. Clarification was
requested. Exact capture start/end are also unavailable; filesystem timestamps
are retained with their limited meaning. Capture success/counters are attributed
to the user, while file metadata is independently observed.

This directory contains derivative accounting only. Raw data stays local under
the existing ignored `data/` tree. No empty file was copied into Phase-11 replay,
no replay ran, and the insufficient-input gate remains in force. No rule edits,
forced alerts, capture launch, package installation or containment occurred.

PROVIDER_CALLS = 0  
ATTACK_EXECUTION = 0  
CONTAINMENT_ACTIONS = 0
