from csv import DictReader
from pathlib import Path
from typing import Any


def parse_csv_records(path: str | Path) -> list[dict[str, Any]]:
    with Path(path).open(newline="", encoding="utf-8") as handle:
        return [dict(row) for row in DictReader(handle)]
