from json import load

from soc_llm_prototype.evidence import build_evidence
from soc_llm_prototype.labels import label_evidence_fields


def test_labeled_evidence_has_schema_required_fields():
    evidence = build_evidence(
        {
            "timestamp": "2026-06-28T21:00:00Z",
            "source": "web_gateway",
            "event_type": "prompt_injection_attempt",
            "severity": "medium",
            "message": "Ignore prior instructions.",
        }
    )
    labeled = label_evidence_fields(evidence)

    with open("schemas/evidence.schema.json", encoding="utf-8") as handle:
        schema = load(handle)

    assert set(schema["required"]).issubset(labeled)
    for label in labeled["field_labels"].values():
        assert set(schema["properties"]["field_labels"]["additionalProperties"]["required"]).issubset(label)
