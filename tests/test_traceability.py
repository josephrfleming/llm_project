from json import dump, load
from unittest.mock import patch

from soc_llm_prototype.storage import append_jsonl
from soc_llm_prototype.traceability import check_traceability, check_traceability_files


def _report(evidence_refs=None, claim_refs=None):
    evidence_refs = ["evidence-001"] if evidence_refs is None else evidence_refs
    claim_refs = ["evidence-001"] if claim_refs is None else claim_refs
    return {
        "verdict": "prompt_injection_attempt",
        "severity": "medium",
        "summary": "A local mock report.",
        "evidence_refs": evidence_refs,
        "claims": [
            {
                "claim_text": "A cited claim.",
                "evidence_refs": claim_refs,
                "confidence": 0.8,
            }
        ],
        "recommended_actions": ["Review cited evidence."],
    }


def test_report_with_valid_evidence_refs_passes_traceability_check():
    evidence = [{"id": "evidence-001"}]

    result = check_traceability(evidence, _report())

    assert result["valid"] is True
    assert result["missing_evidence_refs"] == []
    assert result["claims_without_refs"] == []


def test_report_referencing_nonexistent_evidence_id_fails():
    evidence = [{"id": "evidence-001"}]

    result = check_traceability(evidence, _report(evidence_refs=["missing-id"], claim_refs=["missing-id"]))

    assert result["valid"] is False
    assert result["missing_evidence_refs"] == ["missing-id"]
    assert result["claim_ref_results"][0]["valid"] is False


def test_claim_with_no_evidence_refs_fails_traceability_check():
    evidence = [{"id": "evidence-001"}]

    result = check_traceability(evidence, _report(claim_refs=[]))

    assert result["valid"] is False
    assert result["claims_without_refs"] == [0]
    assert result["claim_ref_results"][0]["valid"] is False


def test_checker_reports_unused_evidence_ids():
    evidence = [{"id": "evidence-001"}, {"id": "evidence-002"}]

    result = check_traceability(evidence, _report())

    assert result["unused_evidence_ids"] == ["evidence-002"]


def test_traceability_file_check_writes_result_and_makes_no_api_call(tmp_path):
    evidence_path = tmp_path / "evidence.jsonl"
    response_path = tmp_path / "response.json"
    output_path = tmp_path / "traceability_report.json"
    append_jsonl(evidence_path, {"id": "evidence-001"})
    with response_path.open("w", encoding="utf-8") as handle:
        dump(_report(), handle)

    with patch("soc_llm_prototype.llm_client.build_default_client") as build_default_client:
        result = check_traceability_files(evidence_path, response_path, output_path)

    build_default_client.assert_not_called()
    assert result["valid"] is True
    with output_path.open(encoding="utf-8") as handle:
        written = load(handle)
    assert written == result
