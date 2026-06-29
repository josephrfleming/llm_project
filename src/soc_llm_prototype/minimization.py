from copy import deepcopy
from typing import Any

ATTACKER_PLACEHOLDER = "[REDACTED_ATTACKER_CONTROLLED_STRING]"
HASH_KEYS = {"hash_alg", "raw_value_hash", "value_type"}


def minimize_evidence_for_llm(evidence: dict[str, Any]) -> dict[str, Any]:
    canonical = deepcopy(evidence)
    field_labels = deepcopy(canonical.get("field_labels", {}))
    raw = canonical.get("raw", {})

    return {
        "evidence_id": canonical.get("id") or canonical.get("evidence_id"),
        "source": canonical.get("source"),
        "event_type": canonical.get("event_type"),
        "severity": canonical.get("severity"),
        "timestamp": canonical.get("timestamp"),
        "metadata": deepcopy(canonical.get("metadata", {})),
        "field_labels": field_labels,
        "raw": _minimize_raw(raw, field_labels) if isinstance(raw, dict) else {},
    }


def _minimize_raw(raw: dict[str, Any], field_labels: dict[str, Any], prefix: str = "raw") -> dict[str, Any]:
    minimized: dict[str, Any] = {}
    for key, value in raw.items():
        path = f"{prefix}.{key}"
        minimized[key] = _minimize_value(value, field_labels, path)
    return minimized


def _minimize_value(value: Any, field_labels: dict[str, Any], path: str) -> Any:
    label = field_labels.get(path, {})
    attacker_controlled = bool(label.get("attacker_controlled"))

    if _is_hashed_string(value):
        minimized = {
            "value_type": value["value_type"],
            "hash_alg": value["hash_alg"],
            "raw_value_hash": value["raw_value_hash"],
        }
        if attacker_controlled:
            minimized["placeholder"] = ATTACKER_PLACEHOLDER
        return minimized

    if isinstance(value, dict):
        return _minimize_raw(value, field_labels, path)

    if isinstance(value, list):
        return [_minimize_value(item, field_labels, f"{path}[]") for item in value]

    if isinstance(value, bool | int | float) or value is None:
        return value

    if attacker_controlled:
        return {"placeholder": ATTACKER_PLACEHOLDER, "value_type": type(value).__name__}

    return {"value_type": type(value).__name__}


def _is_hashed_string(value: Any) -> bool:
    return isinstance(value, dict) and HASH_KEYS.issubset(value) and value.get("value_type") == "string"
