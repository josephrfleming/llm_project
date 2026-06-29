from soc_llm_prototype.storage import append_jsonl, read_csv, read_jsonl, write_csv, write_jsonl


def test_jsonl_round_trip(tmp_path):
    path = tmp_path / "evidence.jsonl"

    append_jsonl(path, {"id": "one", "severity": "high"})
    append_jsonl(path, {"id": "two", "severity": "low"})

    assert read_jsonl(path) == [
        {"id": "one", "severity": "high"},
        {"id": "two", "severity": "low"},
    ]


def test_csv_round_trip(tmp_path):
    path = tmp_path / "reports.csv"
    records = [{"id": "one", "risk": "high"}, {"id": "two", "risk": "low"}]

    write_csv(path, records)

    assert read_csv(path) == records


def test_write_jsonl_replaces_existing_file(tmp_path):
    path = tmp_path / "evidence.jsonl"
    append_jsonl(path, {"id": "old"})

    write_jsonl(path, [{"id": "new"}])

    assert read_jsonl(path) == [{"id": "new"}]
