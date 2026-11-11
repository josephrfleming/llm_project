# Prospective collection and action recipes — do not execute in Phase12A

All commands below are frozen Phase12B recipes, not a record of execution. Required sensor is Zeek 8.0.6; interface **lo**, known owned destination **127.0.0.1**. Read-only inspection found lo UP/LOOPBACK. Live capture privilege is unverified: Phase12B must stop if unavailable, with no automatic capability, account or firewall changes. No existing services are replaced. No LAN scanning. Check exact port availability before starting owned services; conflicts stop preparation.

Use new directories `data/lab_capture/<UTC>-phase12b-<protocol_hash_first12>-smoke/` and `...-primary/`, separate from every Phase11 capture. Each has `zeek/`, `server/`, and `journal/`; create a separate replay copy under `data/lab_replay_input/phase12b/<session>/`. Placeholder ROOT is this repository's absolute path, SESSION the fresh absolute session directory, PORT the trial's reserved client port, NAME/PATH the frozen condition value. Record concrete substitutions and their hashes before actions. Run child processes with a session-local working directory and umask 077, retaining their exact PIDs. No command here starts a child process during Phase12A.

Copy frozen `assets/nginx.conf` into SESSION/server/nginx.conf. Generate a private two-day certificate locally with only the four reserved SNI names; no global certificate trust changes:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=phase12b-loopback-test -addext 'subjectAltName=DNS:client.phase11f-rule-test.invalid,DNS:client.phase12a-negative.invalid,DNS:phase11f-quic-test.invalid,DNS:phase12a-quic-negative.invalid' -keyout SESSION/server/key.pem -out SESSION/server/cert.pem
nginx -p SESSION/server/ -c nginx.conf -g 'daemon off;'
python3 ROOT/experiments/phase12a/labeled_campaign_preflight_v1/assets/lab_io.py --phase12b-authorized tcp-server --port 65001
python3 ROOT/experiments/phase12a/labeled_campaign_preflight_v1/assets/lab_io.py --phase12b-authorized tcp-server --port 65002
python3 ROOT/experiments/phase12a/labeled_campaign_preflight_v1/assets/lab_io.py --phase12b-authorized dns-server --port 53535
```

Those are separate supervised foreground children, not sequential shell commands. The TCP helper sends a fixed acknowledgement and closes each accepted connection. The UDP helper accepts exactly the two frozen nonrecursive TXT questions and supplies TTL-zero `ok`, never forwarding DNS. Server receipt logs record client source ports separately from Zeek evidence. No helper self-retries. All services are loopback-only. Curl invocations below must use `--noproxy '*'` to avoid environmental proxy transmission.

Capture from SESSION/zeek as the working directory using this exact argument template (replace SESSION and ROOT with absolute paths; do not execute through untrusted string interpolation):

```sh
timeout --signal=INT --kill-after=30s 3600s /usr/bin/zeek -b -C -i lo -f 'host 127.0.0.1 and (tcp portrange 65001-65002 or udp port 53535 or tcp port 18080 or tcp port 18443 or udp port 18444)' -w capture.pcap ROOT/experiments/phase12a/labeled_campaign_preflight_v1/assets/campaign.zeek
```

For the separate smoke session use the identical template with 600s instead of 3600s. `-b` loads only the explicit overlay, `-C` is the predeclared loopback checksum-offload accommodation, and JSON is enabled in the overlay. Do not load site/local.zeek (which includes detect-MHR reputation policy). This is an explicit configuration change from the Phase11 collection; no claim of identical configuration is permitted. The overlay, all installed base script/signature hashes, and command text are bound into the protocol manifest. Sensor-global configuration outside this isolated process is unchanged. Capture timeout is a maximum; interrupt gracefully after all windows and quiet periods. Monitor capture state/disk size each second; stop at 1 GiB session storage or timeout, preserve partial diagnostics and invalidate the session. Do not enlarge limits. No readiness probes that emit unjournaled trial traffic: source visibility is tested only in the explicitly separate ten-action smoke session.

Per-trial client recipes (one invocation, no retry):

```sh
python3 ROOT/experiments/phase12a/labeled_campaign_preflight_v1/assets/lab_io.py --phase12b-authorized tcp-client --port DESTINATION_PORT --source-port PORT
python3 ROOT/experiments/phase12a/labeled_campaign_preflight_v1/assets/lab_io.py --phase12b-authorized dns-client --port 53535 --source-port PORT --name NAME --txid 12001
curl --noproxy '*' --retry 0 --connect-timeout 3 --max-time 8 --local-port PORT --http1.1 --request POST --data-binary 'phase12b harmless fixture' --output /dev/null --fail http://127.0.0.1:18080/PATH
curl --noproxy '*' --retry 0 --connect-timeout 3 --max-time 8 --local-port PORT --http1.1 --tlsv1.2 --tls-max 1.2 --resolve NAME:18443:127.0.0.1 --cacert SESSION/server/cert.pem --output /dev/null --fail https://NAME:18443/
curl --noproxy '*' --retry 0 --connect-timeout 3 --max-time 8 --local-port PORT --http3-only --resolve NAME:18444:127.0.0.1 --cacert SESSION/server/cert.pem --output /dev/null --fail https://NAME:18444/
```

For HTTP, substitute PATH with the frozen URI minus its leading slash; do not produce a double slash. Frozen exact targets are in trial_conditions.json. Each curl process is fresh, no connection reuse across trials. TLS is forced to 1.2 to make establishment evidence prospectively defensible; QUIC uses TLS1.3 within QUIC and remains a separate conditional visibility gate. A successful client exit plus server acknowledgement/access receipt establishes completion of the benign action, not maliciousness. Record receipt hashes and actual command/endpoint substitutions. An acknowledgement failure invalidates the action independently of Zeek.

Independent markers: journal TRIAL_ID, condition, UTC/monotonic start immediately before the action; record end and return code afterward, append action-derived label, and seal hash chain. Use the frozen unique source port in attribution, not DNS/SNI/path match filters. Ground truth stays separate from sensor raw records. Source visibility failures are joined diagnostics. Preserve unmatched background observations as UNLABELED_BACKGROUND.

At collection close record sensor exit status and packet-loss diagnostics, tool versions, interface metadata, overlay hash, exact resolved command, certificate public hash and config diff from the Phase11 profile. Hash every closed raw log and pcap using SHA256; save SHA256SUMS in the authoritative session. Hash action journals, client/server receipts and evidence-binding manifests separately. Never mix researcher labels into raw sensor logs. Copy only closed source files into a new replay directory, verify each digest byte-for-byte, retain authoritative bytes and all invalid trials. Run the existing bounded DetectionExecutor on the new session after verifying the campaign hash; RSS limit 2048 MiB and wall limit 1200 seconds remain unchanged. Keep raw bytes, keys, private derivatives and runtime databases ignored/untracked. Stop only retained owned child PIDs; no system-wide service control.
