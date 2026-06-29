from soc_llm_prototype.parsers.suricata import parse_suricata_evidence
from soc_llm_prototype.parsers.wazuh import parse_wazuh_evidence


def test_parse_suricata_evidence_normalizes_alert():
    evidence = parse_suricata_evidence(
        {
            "timestamp": "2026-06-28T21:15:00Z",
            "event_type": "alert",
            "src_ip": "192.0.2.10",
            "dest_ip": "198.51.100.20",
            "alert": {"severity": 2, "signature": "Possible prompt injection payload"},
        }
    )

    assert evidence.source == "suricata"
    assert evidence.severity == "high"
    assert evidence.summary == "Possible prompt injection payload"
    assert evidence.metadata["parser"] == "suricata"


def test_parse_wazuh_evidence_normalizes_rule():
    evidence = parse_wazuh_evidence(
        {
            "timestamp": "2026-06-28T21:20:00Z",
            "rule": {
                "level": 10,
                "description": "Suspicious instruction override detected",
                "groups": ["prompt_injection"],
            },
            "agent": {"name": "soc-endpoint-01"},
        }
    )

    assert evidence.source == "wazuh"
    assert evidence.event_type == "prompt_injection"
    assert evidence.severity == "high"
    assert evidence.metadata["parser"] == "wazuh"
