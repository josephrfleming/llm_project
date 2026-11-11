"""Offline deterministic fixture replay, raw integrity, and schema checks."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import jsonschema
from evidence_first_soc.storage import Store
from evidence_first_soc.ingest import ingest_file
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.case_builder import build_case

root = Path(__file__).resolve().parents[1]
for path in (root / "schemas").glob("*.json"):
    jsonschema.Draft202012Validator.check_schema(json.loads(path.read_text()))
with TemporaryDirectory(prefix="soc-integrity-") as directory:
    store = Store(directory)
    events = []
    for source in ("suricata", "zeek", "sysmon", "wazuh"):
        path = root / "tests" / "fixtures" / f"{source}.jsonl"
        refs = ingest_file(path, source, "lab", store)
        if b"".join(store.read_raw(ref.raw_record_id) for ref in refs) != path.read_bytes():
            raise RuntimeError("source reconstruction failed")
        for ref in refs:
            event = normalize(ref, store.read_raw(ref.raw_record_id))
            store.save_event(event)
            events.append(event)
    if sorted(events, key=lambda e: e.event_id) != store.events():
        raise RuntimeError("index replay mismatch")
    if build_case(events) != build_case(list(reversed(events))):
        raise RuntimeError("case replay mismatch")
    print(f"Verified {len(events)} raw records and normalized events, deterministic case replay, and 7 schemas")
