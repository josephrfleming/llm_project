# Saved real lab logs: preparation only

These commands read saved JSONL files. No network capture, endpoint changes,
firewall changes or containment is performed. Use a separate local data directory.

```sh
soc --data-dir lab-data normalize history/suricata/eve.json --source suricata --sensor lab-suricata
for file in history/zeek/*.json; do
    soc --data-dir lab-data normalize "$file" --source zeek --sensor lab-zeek
done
for file in history/wazuh/*.json; do
    soc --data-dir lab-data normalize "$file" --source wazuh --sensor lab-wazuh
done
```

The current CLI takes one file at a time and each file must contain JSON objects,
one per line (not an array, XML, or a multi-line pretty-printed document). `ingest`
can replace `normalize` to preserve raw records without populating the analytical
index. The existing `graph build` command takes an exported normalized JSONL history.
For example, after successful normalization:

```sh
.venv/bin/python - <<'PY'
from pathlib import Path
from evidence_first_soc.storage import Store
store = Store('lab-data')
Path('lab-events.jsonl').write_text(''.join(e.model_dump_json()+'\n' for e in store.events()))
PY
soc --data-dir lab-data graph build lab-events.jsonl
soc --data-dir lab-data graph verify
```

Routing defaults to at most 1,000 events; the Phase-6 evaluation explicitly uses the
existing configurable 10,000-event cap. Do not assume this preparation interface
is an unbounded ingestion service. Choose appropriate sensor IDs and preserve
source files: clocks remain uncalibrated unless independent metadata is supplied.
