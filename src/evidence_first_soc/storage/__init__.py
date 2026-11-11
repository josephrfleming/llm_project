"""Exact-byte evidence and rebuildable DuckDB analytics."""
import json
from pathlib import Path
import duckdb
from evidence_first_soc.ir import RawReference, Event
from evidence_first_soc.provenance import digest

class IntegrityError(ValueError):
    pass

class Store:
    def __init__(self, root: str | Path = "data"):
        self.root = Path(root)
        for directory in ("raw", "normalized", "cases"):
            (self.root / directory).mkdir(parents=True, exist_ok=True)

    def _path(self, record_id: str, suffix: str) -> Path:
        import re
        if not re.fullmatch(r"raw_[0-9a-f]{64}", record_id):
            raise ValueError("invalid raw record ID")
        return self.root / "raw" / (record_id + suffix)

    @staticmethod
    def immutable_write(path: Path, data: bytes):
        try:
            with path.open("xb") as stream:
                stream.write(data)
            path.chmod(0o444)
        except FileExistsError:
            if path.read_bytes() != data:
                raise IntegrityError(f"immutable content conflict: {path.name}")

    def save_raw(self, ref: RawReference, data: bytes) -> RawReference:
        if digest(data) != ref.sha256:
            raise IntegrityError("input hash mismatch")
        self.immutable_write(self._path(ref.raw_record_id, ".bin"), data)
        meta = self._path(ref.raw_record_id, ".json")
        if meta.exists():
            old = self.reference(ref.raw_record_id)
            comparable = {"ingest_timestamp"}
            if old.model_dump(exclude=comparable) != ref.model_dump(exclude=comparable):
                raise IntegrityError("raw metadata conflict")
            return old
        self.immutable_write(meta, ref.model_dump_json(indent=2).encode())
        return ref

    def reference(self, record_id: str) -> RawReference:
        ref = RawReference.model_validate_json(self._path(record_id, ".json").read_bytes())
        if ref.raw_record_id != record_id:
            raise IntegrityError("reference ID mismatch")
        return ref

    def verify(self, record_id: str) -> bool:
        ref = self.reference(record_id)
        data = self._path(record_id, ".bin").read_bytes()
        from evidence_first_soc.provenance import stable_id
        expected = stable_id("raw", ref.source, ref.sensor, ref.source_file, str(ref.byte_offset), ref.sha256)
        return digest(data) == ref.sha256 and len(data) == ref.byte_length and expected == record_id

    def read_raw(self, record_id: str) -> bytes:
        if not self.verify(record_id):
            raise IntegrityError("raw evidence failed verification")
        return self._path(record_id, ".bin").read_bytes()

    def connect(self):
        db = duckdb.connect(str(self.root / "analytics.duckdb"))
        db.execute("CREATE TABLE IF NOT EXISTS events (event_id VARCHAR PRIMARY KEY, timestamp TIMESTAMPTZ, source VARCHAR, event_type VARCHAR, raw_record_id VARCHAR, payload JSON)")
        return db

    def save_event(self, event: Event):
        if not self.verify(event.raw_reference.raw_record_id):
            raise IntegrityError("cannot index corrupt raw evidence")
        if self.reference(event.raw_reference.raw_record_id) != event.raw_reference:
            raise IntegrityError("event reference mismatch")
        from evidence_first_soc.ingest.adapters import normalize
        expected = normalize(event.raw_reference, self.read_raw(event.raw_reference.raw_record_id))
        if expected != event:
            raise IntegrityError("normalized event differs from deterministic replay")
        payload = event.model_dump_json()
        self.immutable_write(self.root / "normalized" / (event.event_id + ".json"), payload.encode())
        with self.connect() as db:
            db.execute("INSERT OR REPLACE INTO events VALUES (?, ?, ?, ?, ?, ?)", [event.event_id, event.timestamp, event.source, event.event_type, event.raw_reference.raw_record_id, payload])

    def events(self) -> list[Event]:
        with self.connect() as db:
            events = [Event.model_validate_json(row[0]) for row in db.execute("SELECT payload FROM events ORDER BY event_id").fetchall()]
        from evidence_first_soc.ingest.adapters import normalize
        for event in events:
            ref = self.reference(event.raw_reference.raw_record_id)
            if normalize(ref, self.read_raw(ref.raw_record_id)) != event:
                raise IntegrityError("analytical event differs from raw replay")
        return events

    def query(self, event_type: str | None = None, limit: int = 100):
        if not 1 <= limit <= 10000:
            raise ValueError("limit must be between 1 and 10000")
        with self.connect() as db:
            return db.execute("SELECT event_id, CAST(timestamp AS VARCHAR), source, event_type, raw_record_id FROM events WHERE (? IS NULL OR event_type = ?) ORDER BY timestamp, event_id LIMIT ?", [event_type, event_type, limit]).fetchall()

    def export_parquet(self, path: str | Path):
        with self.connect() as db:
            db.table("events").write_parquet(str(path))
