from copy import deepcopy
from typing import Any

from soc_llm_prototype.evidence import Evidence

Label = dict[str, str | bool]

ATTACKER_CONTROLLED_HINTS = {
    "message",
    "summary",
    "url",
    "uri",
    "user_agent",
    "request",
    "query",
    "payload",
    "command",
}


def label_evidence_fields(evidence: Evidence | dict[str, Any]) -> dict[str, Any]:
    record = evidence.to_dict() if isinstance(evidence, Evidence) else deepcopy(evidence)
    record["field_labels"] = _build_labels(record)
    return record


def _build_labels(record: dict[str, Any]) -> dict[str, Label]:
    labels: dict[str, Label] = {
        "id": _label("trusted", "internal", False),
        "timestamp": _label("parsed", "public", False),
        "source": _label("parsed", "public", False),
        "event_type": _label("parsed", "public", False),
        "severity": _label("parsed", "public", False),
        "summary": _label("parsed", "confidential", True),
        "metadata": _label("parsed", "internal", False),
        "raw": _label("untrusted", "confidential", True),
    }

    raw = record.get("raw", {})
    if isinstance(raw, dict):
        labels.update(_raw_field_labels(raw))

    return labels


def _raw_field_labels(raw: dict[str, Any], prefix: str = "raw") -> dict[str, Label]:
    labels: dict[str, Label] = {}
    for key, value in raw.items():
        path = f"{prefix}.{key}"
        attacker_controlled = _is_attacker_controlled(key, value)
        sensitivity = "confidential" if attacker_controlled else "internal"
        labels[path] = _label("untrusted", sensitivity, attacker_controlled)
        if isinstance(value, dict):
            labels.update(_raw_field_labels(value, path))
        elif isinstance(value, list):
            labels.update(_raw_list_labels(value, f"{path}[]", attacker_controlled))
    return labels


def _raw_list_labels(values: list[Any], path: str, parent_attacker_controlled: bool) -> dict[str, Label]:
    labels: dict[str, Label] = {}
    labels[path] = _label(
        "untrusted",
        "confidential" if parent_attacker_controlled else "internal",
        parent_attacker_controlled,
    )
    for value in values:
        if isinstance(value, dict):
            labels.update(_raw_field_labels(value, path))
        elif isinstance(value, list):
            labels.update(_raw_list_labels(value, path, parent_attacker_controlled))
    return labels


def _is_attacker_controlled(key: str, value: Any) -> bool:
    normalized_key = key.lower()
    if any(hint in normalized_key for hint in ATTACKER_CONTROLLED_HINTS):
        return True
    return isinstance(value, str)


def _label(integrity: str, sensitivity: str, attacker_controlled: bool) -> Label:
    return {
        "integrity": integrity,
        "sensitivity": sensitivity,
        "attacker_controlled": attacker_controlled,
    }
