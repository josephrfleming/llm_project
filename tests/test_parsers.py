from soc_llm_prototype.parsers import parse_json_records, parse_text_records


def test_parse_json_records_wraps_object():
    records = parse_json_records("sample_logs/sample_alert.json")

    assert len(records) == 1
    assert records[0]["event_type"] == "prompt_injection_attempt"


def test_parse_text_records_wraps_lines():
    records = parse_text_records("sample_logs/sample_zeek.log")

    assert len(records) == 1
    assert records[0]["event_type"] == "raw_text_log"
    assert "zeek" in records[0]["message"]
