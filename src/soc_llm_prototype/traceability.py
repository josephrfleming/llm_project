from json import dump
from pathlib import Path
from typing import Any

from soc_llm_prototype.response_validation import validate_mock_response_file
from soc_llm_prototype.storage import read_jsonl


def check_traceability(evidence_records: list[dict[str, Any]], report: dict[str, Any]) -> dict[str, Any]:
    evidence_ids = _evidence_ids(evidence_records)
    top_level_refs = _string_refs(report.get("evidence_refs", []))
    claim_ref_results = []
    claims_without_refs = []
    missing_refs = set()
    used_refs = set()

    for ref in top_level_refs:
        used_refs.add(ref)
        if ref not in evidence_ids:
            missing_refs.add(ref)

    claims = report.get("claims", [])
    if isinstance(claims, list):
        for index, claim in enumerate(claims):
            claim_refs = _string_refs(claim.get("evidence_refs", [])) if isinstance(claim, dict) else []
            claim_missing = sorted(ref for ref in claim_refs if ref not in evidence_ids)
            used_refs.update(claim_refs)
            missing_refs.update(claim_missing)
            if not claim_refs:
                claims_without_refs.append(index)
            claim_ref_results.append(
                {
                    "claim_index": index,
                    "evidence_refs": claim_refs,
                    "missing_evidence_refs": claim_missing,
                    "valid": bool(claim_refs) and not claim_missing,
                }
            )

    unused_evidence_ids = sorted(evidence_ids - used_refs)
    missing_evidence_refs = sorted(missing_refs)

    return {
        "valid": not missing_evidence_refs and not claims_without_refs,
        "missing_evidence_refs": missing_evidence_refs,
        "unused_evidence_ids": unused_evidence_ids,
        "claims_without_refs": claims_without_refs,
        "claim_ref_results": claim_ref_results,
    }


def check_traceability_files(
    evidence_path: str | Path = "outputs/evidence.jsonl",
    response_path: str | Path = "sample_responses/mock_soc_report_valid.json",
    output_path: str | Path = "outputs/traceability_report.json",
) -> dict[str, Any]:
    evidence_records = read_jsonl(evidence_path)
    report = validate_mock_response_file(response_path)
    result = check_traceability(evidence_records, report)
    write_traceability_result(result, output_path)
    return result


def write_traceability_result(result: dict[str, Any], output_path: str | Path) -> None:
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", encoding="utf-8") as handle:
        dump(result, handle, indent=2, sort_keys=True)
        handle.write("\n")


def _evidence_ids(evidence_records: list[dict[str, Any]]) -> set[str]:
    ids = set()
    for record in evidence_records:
        evidence_id = record.get("id") or record.get("evidence_id")
        if isinstance(evidence_id, str) and evidence_id:
            ids.add(evidence_id)
    return ids


def _string_refs(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str) and item]
