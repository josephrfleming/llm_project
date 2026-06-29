from soc_llm_prototype.evidence import build_evidence, parse_to_evidence


def test_build_evidence_normalizes_record():
    evidence = build_evidence(
        {
            "timestamp": "2026-06-28T21:00:00Z",
            "source": "web_gateway",
            "event_type": "prompt_injection_attempt",
            "severity": "Medium",
            "message": "Ignore prior instructions.",
        }
    )

    assert evidence.id
    assert evidence.severity == "medium"
    assert evidence.summary == "Ignore prior instructions."
    assert evidence.metadata["parser"] == "generic"


def test_parse_to_evidence_dispatches_zeek_parser():
    evidence = parse_to_evidence(
        {
            "timestamp": "2026-06-28T21:10:00Z",
            "source": "sample_zeek",
            "event_type": "raw_text_log",
            "message": "Zeek notice observed.",
            "_telemetry": {"source_file": "sample_zeek.log", "format": "log"},
        }
    )

    assert evidence.source == "zeek"
    assert evidence.metadata["parser"] == "zeek"
    assert evidence.metadata["telemetry"]["format"] == "log"
