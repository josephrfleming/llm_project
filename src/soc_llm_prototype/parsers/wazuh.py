from typing import Any

from soc_llm_prototype.evidence import Evidence, build_evidence


def parse_wazuh_evidence(record: dict[str, Any]) -> Evidence:
    rule = record.get("rule", {})
    agent = record.get("agent", {})
    if not isinstance(rule, dict):
        rule = {}
    if not isinstance(agent, dict):
        agent = {}

    normalized = dict(record)
    normalized["timestamp"] = record.get("timestamp", "")
    normalized["source"] = "wazuh"
    normalized["event_type"] = rule.get("groups", ["wazuh_alert"])[0] if rule.get("groups") else "wazuh_alert"
    normalized["severity"] = _severity(rule.get("level"))
    normalized["message"] = rule.get("description") or record.get("message", "Wazuh alert")
    normalized["agent_name"] = agent.get("name", "")
    return build_evidence(normalized, parser="wazuh")


def _severity(level: Any) -> str:
    try:
        numeric_level = int(level)
    except (TypeError, ValueError):
        return "low"

    if numeric_level >= 12:
        return "critical"
    if numeric_level >= 8:
        return "high"
    if numeric_level >= 4:
        return "medium"
    return "low"
