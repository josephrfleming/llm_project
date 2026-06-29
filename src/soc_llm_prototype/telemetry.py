from pathlib import Path
from typing import Any

from soc_llm_prototype.parsers import (
    parse_csv_records,
    parse_json_records,
    parse_jsonl_records,
    parse_text_records,
)

SUPPORTED_TELEMETRY_SUFFIXES = {".csv", ".json", ".jsonl", ".log", ".txt"}


def load_raw_telemetry(path: str | Path) -> list[dict[str, Any]]:
    source = Path(path)
    if source.is_dir():
        records: list[dict[str, Any]] = []
        for child in sorted(source.iterdir()):
            if child.is_file() and child.suffix.lower() in SUPPORTED_TELEMETRY_SUFFIXES:
                records.extend(load_raw_telemetry(child))
        return records

    parser = _select_parser(source)
    parsed_records = parser(source)
    return [_with_provenance(record, source) for record in parsed_records]


def iter_sample_logs(directory: str | Path = "sample_logs") -> list[Path]:
    root = Path(directory)
    if not root.exists():
        return []
    return [
        path
        for path in sorted(root.iterdir())
        if path.is_file() and path.suffix.lower() in SUPPORTED_TELEMETRY_SUFFIXES
    ]


def _select_parser(path: Path):
    suffix = path.suffix.lower()
    if suffix == ".json":
        return parse_json_records
    if suffix == ".jsonl":
        return parse_jsonl_records
    if suffix == ".csv":
        return parse_csv_records
    if suffix in {".log", ".txt"}:
        return parse_text_records
    msg = f"Unsupported telemetry file type: {path}"
    raise ValueError(msg)


def _with_provenance(record: dict[str, Any], source: Path) -> dict[str, Any]:
    enriched = dict(record)
    enriched["_telemetry"] = {
        "source_path": str(source),
        "source_file": source.name,
        "format": source.suffix.lower().lstrip("."),
    }
    return enriched
