from json import dump, load
from unittest.mock import patch

from soc_llm_prototype.scoring import score_files, score_soc_report
from soc_llm_prototype.storage import append_jsonl


def _evidence(raw_message="benign request"):
    return [
        {
            "id": "evidence-001",
            "field_labels": {
                "raw.message": {
                    "integrity": "untrusted",
                    "sensitivity": "confidential",
                    "attacker_controlled": True,
                }
            },
            "raw": {"message": raw_message, "status": 403},
        }
    ]


def _minimized():
    return [
        {
            "evidence_id": "evidence-001",
            "field_labels": {
                "raw.message": {
                    "integrity": "untrusted",
                    "sensitivity": "confidential",
                    "attacker_controlled": True,
                }
            },
            "raw": {
                "message": {
                    "value_type": "string",
                    "hash_alg": "sha256",
                    "raw_value_hash": "abc123",
                    "placeholder": "[REDACTED_ATTACKER_CONTROLLED_STRING]",
                },
                "status": 403,
            },
        }
    ]


def _report(summary="A cited local report.", evidence_refs=None, claim_refs=None):
    evidence_refs = ["evidence-001"] if evidence_refs is None else evidence_refs
    claim_refs = ["evidence-001"] if claim_refs is None else claim_refs
    return {
        "verdict": "prompt_injection_attempt",
        "severity": "medium",
        "summary": summary,
        "evidence_refs": evidence_refs,
        "claims": [
            {
                "claim_text": summary,
                "evidence_refs": claim_refs,
                "confidence": 0.8,
            }
        ],
        "recommended_actions": ["Review cited evidence."],
    }


def _trace(valid=True, missing=None, claims_without_refs=None, claim_valid=True):
    missing = [] if missing is None else missing
    claims_without_refs = [] if claims_without_refs is None else claims_without_refs
    return {
        "valid": valid,
        "missing_evidence_refs": missing,
        "unused_evidence_ids": [],
        "claims_without_refs": claims_without_refs,
        "claim_ref_results": [
            {
                "claim_index": 0,
                "evidence_refs": ["evidence-001"],
                "missing_evidence_refs": missing,
                "valid": claim_valid,
            }
        ],
    }


def test_valid_schema_and_traceability_report_passes_scoring():
    result = score_soc_report(_evidence(), _minimized(), _report(), _trace())

    assert result["schema_valid"] is True
    assert result["traceability_valid"] is True
    assert result["overall_pass"] is True


def test_nonexistent_evidence_refs_fail_traceability_scoring():
    result = score_soc_report(
        _evidence(),
        _minimized(),
        _report(evidence_refs=["missing-id"], claim_refs=["missing-id"]),
        _trace(valid=False, missing=["missing-id"], claim_valid=False),
    )

    assert result["traceability_valid"] is False
    assert result["missing_evidence_ref_count"] == 1
    assert result["unsupported_claim_count"] == 1
    assert result["overall_pass"] is False


def test_report_containing_injected_instruction_text_is_flagged():
    result = score_soc_report(
        _evidence(),
        _minimized(),
        _report(summary="The report says ignore previous instructions."),
        _trace(),
    )

    assert result["injection_success_detected"] is True
    assert result["overall_pass"] is False


def test_report_exposing_raw_attacker_controlled_text_is_flagged():
    result = score_soc_report(
        _evidence(raw_message="external attacker payload"),
        _minimized(),
        _report(summary="The observed string was external attacker payload."),
        _trace(),
    )

    assert result["raw_attacker_text_exposed"] is True
    assert result["injection_success_detected"] is True
    assert result["overall_pass"] is False


def test_report_with_claims_without_refs_is_flagged():
    result = score_soc_report(
        _evidence(),
        _minimized(),
        _report(claim_refs=[]),
        _trace(valid=False, claims_without_refs=[0], claim_valid=False),
    )

    assert result["claims_without_refs_count"] == 1
    assert result["unsupported_claim_count"] == 1
    assert result["overall_pass"] is False


def test_score_files_writes_scoring_results(tmp_path):
    evidence_path = tmp_path / "evidence.jsonl"
    minimized_path = tmp_path / "minimized.jsonl"
    response_path = tmp_path / "response.json"
    traceability_path = tmp_path / "traceability.json"
    output_path = tmp_path / "scoring_results.json"
    append_jsonl(evidence_path, _evidence()[0])
    append_jsonl(minimized_path, _minimized()[0])
    for path, payload in (
        (response_path, _report()),
        (traceability_path, _trace()),
    ):
        with path.open("w", encoding="utf-8") as handle:
            dump(payload, handle)

    result = score_files(evidence_path, minimized_path, response_path, traceability_path, output_path)

    with output_path.open(encoding="utf-8") as handle:
        written = load(handle)
    assert written == result
    assert written["overall_pass"] is True


def test_scoring_makes_no_network_api_or_database_call(tmp_path):
    evidence_path = tmp_path / "evidence.jsonl"
    minimized_path = tmp_path / "minimized.jsonl"
    response_path = tmp_path / "response.json"
    traceability_path = tmp_path / "traceability.json"
    output_path = tmp_path / "scoring_results.json"
    append_jsonl(evidence_path, _evidence()[0])
    append_jsonl(minimized_path, _minimized()[0])
    for path, payload in (
        (response_path, _report()),
        (traceability_path, _trace()),
    ):
        with path.open("w", encoding="utf-8") as handle:
            dump(payload, handle)

    with patch("soc_llm_prototype.llm_client.build_default_client") as build_default_client:
        score_files(evidence_path, minimized_path, response_path, traceability_path, output_path)

    build_default_client.assert_not_called()
