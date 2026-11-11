# Phase-3 inert synthetic telemetry

`generate.py` defines reproducible scenarios A–J and writes the adjacent JSONL files. Commands, addresses, process identifiers, accounts, and paths are fixture strings; nothing is executed. Addresses use documentation ranges and retrieval uses example.invalid.

A: explicit scoped authentication/session → process → network.
B: same process display identifier on different stable hosts.
C: shared username across hosts and separated time scopes.
D: PID reuse with no lifetime discriminator.
E: two host clocks with ambiguous ordering; tests add offset metadata.
F: process/network observations without an explicit process join.
G: parent edge that bridges a case; removing it drops the residual soft score below threshold.
H: competing legitimate administration and maintenance explanations.
I: retrieval request text without network/file/outcome evidence.
J: explicit failed authentication weakening a successful-authentication explanation.

MachineGuid, BootId, account SIDs and logon IDs are optional synthetic source-extension fields. Their presence is not a claim that every real Sysmon deployment emits them. Unit tests add file-deletion, time-bucket, calibrated-clock, stale-hypothesis, tampering, and dense/sparse identity variants.
