from soc_llm_prototype.telemetry import iter_sample_logs, load_raw_telemetry


def test_load_raw_telemetry_from_json_file():
    records = load_raw_telemetry("sample_logs/sample_alert.json")

    assert len(records) == 1
    assert records[0]["event_type"] == "prompt_injection_attempt"
    assert records[0]["_telemetry"]["format"] == "json"


def test_load_raw_telemetry_from_directory():
    records = load_raw_telemetry("sample_logs")

    formats = {record["_telemetry"]["format"] for record in records}
    assert {"csv", "json", "log"}.issubset(formats)


def test_iter_sample_logs_lists_supported_files():
    paths = iter_sample_logs("sample_logs")

    assert any(path.name == "sample_alert.json" for path in paths)
    assert all(path.suffix in {".csv", ".json", ".jsonl", ".log", ".txt"} for path in paths)
