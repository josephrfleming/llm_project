# Complete manual Phase12D smoke execution; Phase12E remains unauthorized

Current state: READY_FOR_HUMAN_EXECUTION / NOT_EXECUTED. Sudo authentication
requires the researcher. The Phase12C helper is permission-only; do not rerun it
as a smoke collector. No new permission session is necessary.

## 1. Finish permission custody

In a normal interactive terminal, authenticate using `/usr/bin/sudo -v`.
Never pipe or store a password. Hash the two closed files listed as
PENDING_PRIVILEGED_READ in permission_preflight_custody.json using privileged
read access. Exact inputs:

```sh
/usr/bin/sudo -- /usr/bin/sha256sum /home/whitehat/Desktop/evidence-first-soc/data/lab_capture/20260914T223515Z-phase12c-5be04dd609bf-permission-preflight/zeek/capture.pcap /home/whitehat/Desktop/evidence-first-soc/data/lab_capture/20260914T223515Z-phase12c-5be04dd609bf-permission-preflight/zeek/packet_filter.log
```

Save the output as separate private custody metadata under ignored data/, with
sizes and ownership from `stat`, and return the hashes. Do not edit the original
files, chown them, or broaden world permissions. Terminal diagnostics were not
saved by the frozen helper; retain the researcher's statement with that explicit
provenance. Do not use this pcap or packet_filter.log in smoke analysis.

## 2. Launch the frozen smoke sequence once

```sh
/usr/bin/bash /home/whitehat/Desktop/evidence-first-soc/experiments/phase12d/source_visibility_smoke_gate_v1/manual_smoke.sh
```

The shell verifies the original/successor protocol inventories and requests
human terminal authentication. The unprivileged collector then checks Zeek
8.0.6 and exact local ports, creates the one reserved private session from
smoke_session_manifest.json, and starts only the frozen local services. Existing
session or port conflicts stop preparation; no overwrite or automatic retry.
No packets are sent as readiness probes. No software is installed or changed.

The collector implements the Phase12A capture_protocol.md supervised-child,
action-recipe, receipt and journal instructions and source_visibility_requirements.json
numeric-order smoke algorithm. Phase12C supplies only sudo launch handling.
The concrete resolved capture argv and all ten action argv are in the manifests;
their hashes are saved privately before actions. Sensor arguments and overlay
are unchanged. The 600-second capture and 1-GiB bounds are monitored at least
once per second during collection. A startup diagnostic is read solely to
establish capture readiness; detector/source records are never inspected live.

Ten serial actions: 601, 602, 603, 604, 606, positive then negative, source ports
43001 through 43010. Rule605 is excluded. Rule606 remains conditional. Each
action has an eight-second bound, twelve-second observation allowance, then
ten seconds quiet. Client and server receipts determine action status;
canonical journal payloads form a hash chain. The final closed journal is hashed
before analysis. The frozen nginx access format lacks client source port: its
receipt uses the serial action window, loopback peer and single 204 line; this
limitation must remain visible. Sensor attribution still requires the unique
source port and the frozen time/endpoint/family contract.

There are no smoke replacement IDs/ports reserved by Phase12A. The collector
therefore makes no replacements (primary -R1/420xx slots are not smoke slots).
Action failures remain recorded; no parameter changes or outcome-driven retries.
Capture interruption, volume bound or premature child exit stops collection,
preserves partial evidence and forbids automatically repeating the session.

## 3. Close, preserve, then analyze

The collector signals the retained timeout PID with SIGINT; sudo forwards it to
Zeek. It stops only retained service PIDs. Review capture_diagnostics.txt and
collection_state.json, ensuring clean closure and actual packet-loss diagnostics.
Unconfirmed closure prohibits hashing/analysis until actual closure is verified.
A collection_state file is not a source-gate result.

Follow the unchanged Phase12C custody_access_plan.md: hash every closed
authoritative log/pcap first using privileged read access as necessary; retain
sizes, ownership and access state. Preserve SHA256SUMS separately from raw logs.
Create only byte-identical readable source copies at the replay path reserved in
smoke_session_manifest.json. Rehash originals after copying; verify every replay
size and hash. Do not include keys in replay or reports. Validate JSON Lines and
record counts. Seal all journals and receipts independently of source evidence.
Require complete inventories, AUTHORITATIVE_HASH_FAILURES=0 and
REPLAY_COPY_HASH_MISMATCHES=0 before source analysis. Missing hashes are pending,
never zero failures by assumption.

Return the private collection directory and custody inventory for continuation
of Phase12D. Source/detector analysis remains a separate post-close step, using
the existing bounded DetectionExecutor and frozen normalization, applicability,
rules, mappings and requirements (2048 MiB RSS, 1200 seconds). Attribute every
record using campaign_execution.audit.attribute; never select by expected SNI,
DNS name, URI, destination-port predicate or detector result. Report ambiguous
bindings explicitly. Retrieve raw bytes using trace_bindings/trace_raw and join
action → raw locator/hash → normalized observation → applicability → predicate.
Required-field semantics and predicate results remain separate. A present false
TLS establishment value can produce a source-visible predicate mismatch; do not
turn an unexpected rule result into source absence.

Produce the remaining required results only from actual evidence, including
source-record counts, per-rule source statuses, both predicate results,
traceability denominators, custody failures and practical performance metrics.
Reverify all parent/successor hashes and historical preservation afterward.
Do not commit raw data, source bindings, sensitive source values or private keys.

## 4. Absolute stop

No randomized primary order, primary positives, negatives or replacement trials
may run in Phase12D. Even five PASS gates authorize no execution here. Report
readiness only; a separately authorized Phase12E is required. On any source-gate
failure, preserve it and require a successor refreeze; no QUIC repairs or reduced
campaign. Until manual collection is complete, the sole next direction remains
COMPLETE_MANUAL_PHASE12D_SMOKE_EXECUTION.
