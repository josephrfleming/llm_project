from typing import Any

from soc_llm_prototype.evidence import Evidence, build_evidence


def parse_suricata_evidence(record: dict[str, Any]) -> Evidence:
    alert = record.get("alert", {})
    if not isinstance(alert, dict):
        alert = {}

    normalized = dict(record)
    normalized["timestamp"] = record.get("timestamp") or record.get("event_time", "")
    normalized["source"] = "suricata"
    normalized["event_type"] = record.get("event_type", "suricata_alert")
    normalized["severity"] = _severity(alert.get("severity") or record.get("severity"))
    normalized["message"] = alert.get("signature") or record.get("message", "Suricata alert")
    normalized["src_ip"] = record.get("src_ip", "")
    normalized["dest_ip"] = record.get("dest_ip", "")
    return build_evidence(normalized, parser="suricata")


def _severity(value: Any) -> str:
    if isinstance(value, int):
        if value <= 1:
            return "critical"
        if value == 2:
            return "high"
        if value == 3:
            return "medium"
        return "low"
    if isinstance(value, str) and value:
        return value.lower()
    return "low"
