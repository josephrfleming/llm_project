from pathlib import Path
from typing import Any


def parse_text_records(path: str | Path) -> list[dict[str, Any]]:
    source = Path(path)
    records: list[dict[str, Any]] = []
    with source.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            message = line.strip()
            if not message:
                continue
            records.append(
                {
                    "timestamp": "",
                    "source": source.stem,
                    "event_type": "raw_text_log",
                    "severity": "low",
                    "message": message,
                    "line_number": line_number,
                }
            )
    return records
