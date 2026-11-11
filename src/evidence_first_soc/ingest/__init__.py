"""JSONL ingestion: preserve each line before parsing, including failures."""
import json
import math
from pathlib import Path
from evidence_first_soc.ir import RawReference, now
from evidence_first_soc.provenance import digest, stable_id
from evidence_first_soc.storage import Store

SOURCES = ("suricata", "zeek", "sysmon", "wazuh", "snort")

class RecordError(ValueError):
    pass

def parse(data: bytes) -> dict:
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result
    def invalid(value):
        raise ValueError(f"nonfinite JSON number: {value}")
    def finite_float(value):
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("nonfinite JSON number")
        return number
    obj = json.loads(data.decode("utf-8"), object_pairs_hook=pairs, parse_constant=invalid, parse_float=finite_float)
    if not isinstance(obj, dict):
        raise ValueError("record must be a JSON object")
    return obj

def identity(obj: dict, source: str) -> str | None:
    system = obj.get("data", {}).get("win", {}).get("system", {}) if isinstance(obj.get("data"), dict) else {}
    value = obj.get("uid", obj.get("flow_id", obj.get("EventRecordID", obj.get("id", system.get("eventRecordID")))))
    return str(value) if value is not None else None

def ingest_file(path: str | Path, source: str, sensor: str, store: Store) -> list[RawReference]:
    if source not in SOURCES or not sensor.strip():
        raise ValueError("supported source and nonempty sensor required")
    path = Path(path).resolve()
    refs, failures = [], []
    offset = 0
    with path.open("rb") as stream:
        for line_number, data in enumerate(stream, 1):
            sha = digest(data)
            record_id = stable_id("raw", source, sensor, str(path), str(offset), sha)
            problem, source_identity = None, None
            try:
                source_identity = identity(parse(data), source)
            except (ValueError, TypeError, AttributeError, RecursionError) as exc:
                problem = str(exc)
            ref = RawReference(raw_record_id=record_id, sha256=sha, source=source, sensor=sensor, source_file=str(path), source_event_identity=source_identity, ingest_timestamp=now(), byte_offset=offset, byte_length=len(data))
            refs.append(store.save_raw(ref, data))
            if problem:
                failures.append(f"line {line_number} [{record_id}]: {problem}")
            offset += len(data)
    if failures:
        raise RecordError("raw preserved; parsing rejected: " + "; ".join(failures))
    return refs
