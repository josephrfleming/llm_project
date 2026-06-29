from typing import Any

from soc_llm_prototype.evidence import Evidence, build_evidence


def parse_zeek_evidence(record: dict[str, Any]) -> Evidence:
    normalized = dict(record)
    normalized["timestamp"] = record.get("timestamp") or record.get("ts", "")
    normalized["source"] = "zeek"
    normalized["event_type"] = record.get("event_type", "zeek_notice")
    normalized["severity"] = record.get("severity", "medium")
    normalized["message"] = record.get("message") or record.get("note", "Zeek notice")
    return build_evidence(normalized, parser="zeek")
