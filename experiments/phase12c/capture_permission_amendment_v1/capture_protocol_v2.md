# Capture protocol v2 — privilege wrapper amendment
Parent: Phase12A capture_protocol.md, SHA256 f31c74f253b0918f1406f001804fd8ba8b2e23e723bf9bad4cc6e1d4c8cb79b0.
Parent campaign SHA256 3f562a79c2bb4fc98651024b5c45d1af00d1611d43872fb567c27bf56aebfb5d.

CAPTURE_PRIVILEGE_MODE = SUDO_ZEEK_PROCESS

The command below is mechanically derived by shlex parsing the one frozen timeout/Zeek command. Only `sudo --` is inserted immediately before `/usr/bin/zeek`. ROOT substitution is the absolute repository path. Original:

```sh
timeout --signal=INT --kill-after=30s 3600s /usr/bin/zeek -b -C -i lo -f 'host 127.0.0.1 and (tcp portrange 65001-65002 or udp port 53535 or tcp port 18080 or tcp port 18443 or udp port 18444)' -w capture.pcap ROOT/experiments/phase12a/labeled_campaign_preflight_v1/assets/campaign.zeek
```

Successor:

```sh
timeout --signal=INT --kill-after=30s 3600s sudo -- /usr/bin/zeek -b -C -i lo -f 'host 127.0.0.1 and (tcp portrange 65001-65002 or udp port 53535 or tcp port 18080 or tcp port 18443 or udp port 18444)' -w capture.pcap ROOT/experiments/phase12a/labeled_campaign_preflight_v1/assets/campaign.zeek
```

The frozen smoke variant still substitutes 600s for 3600s. All Zeek arguments remain identical, including -b, -C, lo, the exact filter, capture.pcap and the original hashed overlay. JSON logging is unchanged. The timeout process remains unprivileged; sudo's normal signal forwarding delivers Ctrl-C to Zeek. No environment preservation switch is added. Before starting the timed child, the human authenticates interactively with /usr/bin/sudo -v. This is credential validation only, not a privileged workload; only Zeek is launched as the privileged capture workload. Do not supply a password through files, pipelines or environment variables. The manual helper retains the unprivileged timeout PID and forwards Ctrl-C to it, preserving the frozen timeout flags. This launch handling follows local timeout --help, which documents TTY limitations for nested commands. No --foreground option is added. If local sudo policy prevents the validated credentials from being used by this child, report FAIL without changing policy or command flags.

Every Phase12A requirement remains in force except the privilege wrapper and the corresponding post-close access handling anticipated for root-created files. The unchanged 1 GiB session bound and one-second monitoring requirement remain for future campaign capture, as do 600/3600-second capture caps and 2048 MiB / 1200-second analysis caps. The permission test is deliberately separate and manually ended after about five seconds; it is not a campaign capture. Stop immediately if an unexpected error or volume appears. No smoke or client/server startup occurs in this test.

Future campaign sessions retain the original Phase12A naming template and parent protocol hash prefix; record the successor campaign hash separately in session metadata to avoid an undeclared naming change. The new permission-only session has a distinct phase12c suffix and must never enter campaign analysis. Preserve authoritative root-owned files; see custody_access_plan.md. No modifications to sensor scripts or software, rule605 exclusion, rule606 conditional gate, 25 positive/25 negative primary trials, labels, seeded order, attribution or endpoint logic are authorized.

A successful manual permission test allows only a separately authorized future phase to attempt the original ten smoke actions. All five source gates must still pass before any of the fifty primary trials. Privileged packet capture does not establish source visibility or detection efficacy.
