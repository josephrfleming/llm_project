from dataclasses import asdict, dataclass
from hashlib import sha256
from json import dumps
from typing import Any


@dataclass(frozen=True)
class Evidence:
    id: str
    timestamp: str
    source: str
    event_type: str
    severity: str
    summary: str
    metadata: dict[str, Any]
    raw: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_evidence(record: dict[str, Any], parser: str = "generic") -> Evidence:
    timestamp = str(record.get("timestamp", ""))
    source = str(record.get("source", "unknown"))
    event_type = str(record.get("event_type", "unknown"))
    severity = str(record.get("severity", "low")).lower()
    message = str(record.get("message", "No message provided."))
    evidence_id = sha256(dumps(record, sort_keys=True).encode("utf-8")).hexdigest()[:16]

    return Evidence(
        id=evidence_id,
        timestamp=timestamp,
        source=source,
        event_type=event_type,
        severity=severity,
        summary=message,
        metadata=_metadata(record, parser),
        raw=record,
    )


def parse_to_evidence(record: dict[str, Any]) -> Evidence:
    source = str(record.get("source", "")).lower()
    telemetry = record.get("_telemetry", {})
    source_file = str(telemetry.get("source_file", "")).lower() if isinstance(telemetry, dict) else ""

    if "suricata" in source or "suricata" in source_file:
        from soc_llm_prototype.parsers.suricata import parse_suricata_evidence

        return parse_suricata_evidence(record)
    if "zeek" in source or "zeek" in source_file:
        from soc_llm_prototype.parsers.zeek import parse_zeek_evidence

        return parse_zeek_evidence(record)
    if "wazuh" in source or "wazuh" in source_file:
        from soc_llm_prototype.parsers.wazuh import parse_wazuh_evidence

        return parse_wazuh_evidence(record)
    return build_evidence(record)


def _metadata(record: dict[str, Any], parser: str) -> dict[str, Any]:
    telemetry = record.get("_telemetry", {})
    metadata = {
        "parser": parser,
        "telemetry": telemetry if isinstance(telemetry, dict) else {},
    }

    for key in ("src_ip", "dest_ip", "request_id", "line_number"):
        if key in record:
            metadata[key] = record[key]

    nested_metadata = record.get("metadata", {})
    if isinstance(nested_metadata, dict):
        metadata.update(nested_metadata)

    return metadata
