# Human-only loopback permission preflight
Do not run during Codex Phase12C. No sudo password is requested, stored or automated by the repository. No services, DNS queries, HTTP requests, TLS or QUIC connections, or smoke/primary trials are started by this helper.

In a normal interactive researcher terminal, run exactly:

```sh
/usr/bin/bash /home/whitehat/Desktop/evidence-first-soc/experiments/phase12c/capture_permission_amendment_v1/manual_permission_preflight.sh
```

This verifies the original and amended protocol inventories before creating a fresh ignored session. It then runs the following exact derived command from that session's zeek directory:

```sh
/usr/bin/timeout --signal=INT --kill-after=30s 600s /usr/bin/sudo -- /usr/bin/zeek -b -C -i lo -f 'host 127.0.0.1 and (tcp portrange 65001-65002 or udp port 53535 or tcp port 18080 or tcp port 18443 or udp port 18444)' -w capture.pcap /home/whitehat/Desktop/evidence-first-soc/experiments/phase12a/labeled_campaign_preflight_v1/assets/campaign.zeek
```

The helper first runs /usr/bin/sudo -v for human terminal authentication, before the unchanged timed capture command. It launches no privileged workload other than Zeek. Local timeout --help explains that a nested command may lack foreground TTY access; pre-authentication avoids a password prompt there, and an explicit Ctrl-C handler signals the retained unprivileged timeout PID. This is privilege-launch handling, not a sensor or scientific change. Sudo may ask for your password directly on the terminal. Do not pipe it, use sudo -S, save it, or enable sudo -E. If denied, stop. The original 600-second smoke safety timeout is retained, but **press Ctrl-C once about five seconds after startup**; do not wait for the timeout. The test generates no deliberate traffic and starts no test services. Ambient packets can exist; zero packets is valid.

Expected successful startup indicator: `listening on lo`. This string is present in the installed Zeek binary. It must be followed by a normal manually interrupted shutdown without capture errors. A pcap filename alone is not proof that lo opened. Verify Zeek actually terminates and record the final packet-processing summary, even if all counts are zero. The helper records timestamps and exit status but does not infer PASS. Authentication denial, permission error, startup failure, forced kill, timeout, or uncertain cleanup means FAIL. Do not launch another capture to repair a failed result under this handoff.

Return exactly one LOOPBACK_CAPTURE_PERMISSION value, PASS or FAIL, with:

- permission_session_id and CAMPAIGN_PROTOCOL_V2_HASH (shown/stored by helper);
- Zeek version and original sensor configuration SHA256;
- observed `listening on lo`: true/false;
- began packet processing: true/false (zero packets allowed);
- actual start/end UTC, stop method (manual Ctrl-C), exit status;
- clean termination: true/false, final diagnostics and packet counts if available;
- authoritative file inventory/hashes and access/copy verification status after closure;
- campaign smoke actions = 0 and primary trials = 0.

PASS requires successful interface open, entry into packet processing and confirmed clean termination. Otherwise FAIL. No manual result has been supplied or claimed in Phase12C. Incidental permission-test files remain ignored and excluded from all campaign evidence. If root-owned files need reading, use the post-close custody access plan; never broaden authoritative world permissions.
