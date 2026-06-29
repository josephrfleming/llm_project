from json import loads
from pathlib import Path
from typing import Any


def parse_jsonl_records(path: str | Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with Path(path).open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            payload = loads(line)
            if not isinstance(payload, dict):
                msg = f"Expected JSON object on line {line_number} in {path}"
                raise ValueError(msg)
            records.append(payload)
    return records
