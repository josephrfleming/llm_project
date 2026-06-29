from json import load
from pathlib import Path
from typing import Any


def parse_json_records(path: str | Path) -> list[dict[str, Any]]:
    with Path(path).open(encoding="utf-8") as handle:
        payload = load(handle)

    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        return [payload]
    msg = f"Expected JSON object or array in {path}"
    raise ValueError(msg)
