# Post-collection handoff — do not execute replay in Phase 11A

There is no Phase-11 resume CLI or implemented real-lab replay wrapper in this
baseline. The prior gate explicitly deferred implementation. Do not invent a
`phase11_run.py` invocation or substitute the synthetic Phase-10 harness. The
following exact offline steps prepare saved input; the last step is a separate
resumed Phase-11 implementation/evaluation task.

After installation, scope/config review and a separately launched capture has
stopped and flushed, from `/home/whitehat/Desktop/evidence-first-soc`:

```sh
# Replace SESSION with the actual non-sensitive session directory.
python3 scripts/lab_telemetry_tools.py import-file \
  --source data/lab_capture/SESSION/suricata/eve.json \
  --family suricata --name eve.json
python3 scripts/lab_telemetry_tools.py scan data/lab_replay_input/suricata/eve.json
cp experiments/phase11a/lab_telemetry_collection_v1/capture_manifest_template.json \
  data/lab_replay_work/acquisition_metadata.json
```

Edit that private metadata file with actual UTC start/end, actual interface,
sensor_versions mapping, acquisition notes and command_config_metadata (argument
vector plus private config snapshot path/hash). Unknown values stay null, never
invented. Keep an optional activity journal in lab_replay_work and provide its
repository-relative or absolute path. This template is metadata, not raw telemetry
and not the Phase-11 optional acquisition.json files-array schema.

```sh
python3 scripts/lab_telemetry_tools.py manifest \
  --input data/lab_replay_input \
  --metadata data/lab_replay_work/acquisition_metadata.json \
  --output data/lab_replay_work/capture_manifest.json
 git check-ignore data/lab_replay_input/suricata/eve.json \
  data/lab_replay_work/capture_manifest.json
 git ls-files data/lab_replay_input data/lab_capture data/lab_replay_work
```

The last command must return no paths. Do not stage raw input or private metadata.
For Zeek, repeat import-file once per closed JSON log with `--family zeek` and a
unique neutral filename, then scan each explicit file and regenerate a manifest
to a new output filename. Wazuh JSON archives/alerts and Sysmon JSON exports may
be copied similarly only after availability and schema inspection. Audit ENRICHED
text and Sysmon binary EVTX have no supported import-to-adapter path; preserve
originals and record unsupported format, do not relabel them JSON.

Manifest generation refuses empty input, follows the Phase-11 canonical sorted
path/family/size/SHA256 dataset identity protocol and does not parse or alter raw
bytes. A repeated manifest must use a new output path (overwrite is refused).
Scanner findings require private review; they do not authorize source rewriting.

Then request: “Resume Phase 11 from the unchanged missing-input gate with saved
real files in data/lab_replay_input and private custody metadata in
 data/lab_replay_work/capture_manifest.json. Implement the deferred replay wrapper,
freeze adapter/policy revisions, enumerate custody and typed per-record outcomes,
run the frozen evaluation sequence, and rehash inputs. No model calls, attacks or
containment.” Follow experiments/phase11/real_lab_telemetry_replay_v1/README.md
for required stages and measurement/disclosure audits. Include malformed lines,
unknown formats/fields and clock uncertainty without silent repair. Implementing
and running that replay remains outside Phase 11A; input availability alone does
not establish scientific pass or benignness.
