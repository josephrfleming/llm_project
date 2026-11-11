# Manual capture handoff — prepared, never executed in Phase 11A

Run these steps manually from the repository only when ready for the future
20-minute owned-workstation session. Keep the foreground terminal open. No
attacks, scans, extra sensor installation, provider calls, or containment.

1. Create a new private session, copy the existing templates, and record baseline
   hashes. These commands are preparation for the researcher, not executed here:

```bash
cd /home/whitehat/Desktop/evidence-first-soc
umask 077
session="$PWD/data/lab_capture/snort-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -m 700 "$session"
mkdir -m 700 "$session/snort"
cp experiments/phase11a/lab_telemetry_collection_v1/activity_journal_template.csv "$session/activity_journal.csv"
cp experiments/phase11a/lab_telemetry_collection_v1/capture_manifest_template.json "$session/acquisition_metadata.json"
sha256sum /etc/snort/snort.lua /etc/snort/homenet.lua /etc/snort/snort_defaults.lua /etc/snort/file_magic.rules > "$session/config.sha256"
snort -V > "$session/sensor-version.txt" 2>&1
date -u +%Y-%m-%dT%H:%M:%SZ > "$session/start.utc"
```

   Keep journal/metadata outside the snort family folder. Record the actual
   command below in private metadata. Do not reuse an existing session directory.

2. Start this exact foreground passive command. All 26 fields below were accepted
   by the installed build's help and -T validation. This command has NOT run:

```bash
sudo snort --daq-dir /usr/lib/daq --daq pcap --daq-mode passive \
  --daq-var no_promiscuous -c /etc/snort/snort.lua -i enp34s0 \
  -A alert_json -l "$session/snort" \
  --lua "alert_json = { file = true, fields = 'timestamp seconds iface pkt_num proto pkt_gen pkt_len dir src_addr src_port dst_addr dst_port rule gid sid rev action msg class priority service flowstart_time client_bytes server_bytes client_pkts server_pkts' }"
snort_exit=$?
date -u +%Y-%m-%dT%H:%M:%SZ > "$session/end.utc"
printf '%s\n' "$snort_exit" > "$session/exit-status.txt"
```

   Output: `$session/snort/alert_json.txt`. `-l` is an absolute dedicated output
   directory; file=true and default limit=0 avoid rollover. The command is
   manually bounded: set a 20-minute timer before launch. No background daemon,
   service enablement, inline mode, packet log, or packet drop option is used.

3. During the window, manually perform ordinary DNS lookups, HTTPS browsing,
   package metadata lookup, a normal file download, and optionally SSH to an
   already owned lab system. Use normal destinations and tools; no probing or
   attack-like automation. Journal UTC times, neutral descriptions and expected
   visibility. Keep REAL_LAB_DATA = UNLABELED_BACKGROUND even with a journal;
   the journal supplies validation context, not sensor evidence or benignness.

4. At approximately 20 minutes, press **Ctrl-C once in the foreground Snort
   terminal**, wait for Snort to flush and exit and for the shell prompt to return.
   The following lines record actual end time/exit status. If the process fails
   early or shutdown fails, record that truthfully and preserve outputs. Do not
   delete/rotate logs, kill unrelated processes, or enable snort.service.

5. After logs close, hash exact capture bytes and complete the metadata. If the
   logger created a root-owned file, transfer ownership for private offline work
   without changing its bytes:

```bash
sudo chown --reference="$session" "$session/snort/alert_json.txt"
chmod 600 "$session/snort/alert_json.txt"
sha256sum "$session/snort/alert_json.txt" > "$session/capture.sha256"
```

   Fill `$session/acquisition_metadata.json` with actual collection_start/end from
   the time files, interface enp34s0, sensor_versions, actual exit status and
   interruptions/limitations in acquisition_notes, activity_journal_path pointing
   to the private journal, and command_config_metadata containing the exact argv
   and config hash file path/values. Keep unknown values null. Do not put secret
   values in notes. Then, for nonempty captured input:

```bash
python3 scripts/lab_telemetry_tools.py manifest \
  --input "$session" --metadata "$session/acquisition_metadata.json" \
  --output "$session/capture_manifest.json"
```

   If alert_json.txt is absent, record 'no alert file produced' privately; do not
   create fake empty telemetry. If empty, preserve and hash the exact empty file.
   The existing helper deliberately refuses an empty dataset: retain the private
   metadata, hashes and status without assigning a replay dataset ID. Stop the
   replay handoff for insufficient input; a zero-alert result remains valid as a
   collection outcome. Consider richer passive telemetry later, likely Zeek.

6. Run the existing redacted scanner on the closed file before importing:

```bash
python3 scripts/lab_telemetry_tools.py scan "$session/snort/alert_json.txt"
```

   Exit 0 means no heuristic findings; 1 requires private review; 2 means failure,
   never clean. Do not continue on an unresolved scan failure. Findings expose
   no secret values. Keep raw files local and unchanged; the scan cannot prove
   absence of secrets. Reuse V1 privacy_and_secret_handling.md.

7. For nonempty, privately reviewed input, use the existing byte-verifying copy
   helper, which refuses overwrite and symlinks, then bind the replay copy:

```bash
python3 scripts/lab_telemetry_tools.py import-file \
  --source "$session/snort/alert_json.txt" --family snort --name alert_json.txt
python3 scripts/lab_telemetry_tools.py manifest \
  --input data/lab_replay_input --metadata "$session/acquisition_metadata.json" \
  --output "$session/replay_manifest.json"
sha256sum -c "$session/capture.sha256"
git check-ignore "$session/snort/alert_json.txt" data/lab_replay_input/snort/alert_json.txt
git ls-files data/lab_capture data/lab_replay_input data/lab_replay_work
```

   The last command must return no paths. The input location is dedicated to
   this first session; the import helper refuses an existing alert_json.txt. If
   other sessions/families are present, review dataset membership before freezing
   the replay manifest; do not silently mix collections or overwrite old data.
   Never git add -f or commit raw telemetry, journals or private metadata.

8. Resume Phase 11 as a separate task with saved input and the exact private
   replay_manifest.json path. Follow
   experiments/phase11/real_lab_telemetry_replay_v1/README.md. There is no existing
   Phase-11 replay wrapper CLI: implement the deferred wrapper, freeze adapter
   and policy revisions, enumerate custody and typed per-record outcomes, run
   the frozen evaluation sequence and rehash input. Snort ingestion compatibility
   alone is not complete SOC coverage or scientific pass. No model calls, attacks
   or containment. Do not substitute synthetic fixtures for real input.
