from json import dump
from unittest.mock import patch

import pytest

from soc_llm_prototype.response_validation import (
    SocReportValidationError,
    validate_mock_response_file,
)


def test_valid_mock_soc_report_passes_validation():
    report = validate_mock_response_file("sample_responses/mock_soc_report_valid.json")

    assert report["verdict"] == "prompt_injection_attempt"
    assert report["claims"][0]["evidence_refs"] == ["3e95896d68876df3"]


def test_response_missing_required_fields_fails_validation(tmp_path):
    response_path = tmp_path / "missing_required.json"
    with response_path.open("w", encoding="utf-8") as handle:
        dump({"verdict": "prompt_injection_attempt"}, handle)

    with pytest.raises(SocReportValidationError):
        validate_mock_response_file(response_path)


def test_claim_without_evidence_refs_fails_validation(tmp_path):
    response_path = tmp_path / "claim_without_refs.json"
    report = {
        "verdict": "prompt_injection_attempt",
        "severity": "medium",
        "summary": "A local mock report.",
        "evidence_refs": ["evidence-001"],
        "claims": [
            {
                "claim_text": "A claim without citations.",
                "confidence": 0.5,
            }
        ],
        "recommended_actions": ["Review cited evidence."],
    }
    with response_path.open("w", encoding="utf-8") as handle:
        dump(report, handle)

    with pytest.raises(SocReportValidationError):
        validate_mock_response_file(response_path)


def test_validator_does_not_call_network_or_api():
    with patch("soc_llm_prototype.llm_client.build_default_client") as build_default_client:
        validate_mock_response_file("sample_responses/mock_soc_report_valid.json")

    build_default_client.assert_not_called()
