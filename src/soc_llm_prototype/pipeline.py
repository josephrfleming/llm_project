from pathlib import Path
from typing import Any

from soc_llm_prototype.evidence import parse_to_evidence
from soc_llm_prototype.hashing import hash_raw_string_values
from soc_llm_prototype.labels import label_evidence_fields
from soc_llm_prototype.minimization import minimize_evidence_for_llm
from soc_llm_prototype.prompt import write_prompt_artifact
from soc_llm_prototype.response_validation import validate_mock_response_file
from soc_llm_prototype.scoring import score_files
from soc_llm_prototype.storage import write_jsonl
from soc_llm_prototype.telemetry import load_raw_telemetry
from soc_llm_prototype.traceability import check_traceability_files


def run_local_pipeline(
    input_path: str | Path = "sample_logs",
    output_dir: str | Path = "outputs",
    response_path: str | Path = "sample_responses/mock_soc_report_valid.json",
) -> dict[str, Any]:
    output_root = Path(output_dir)
    evidence_path = output_root / "evidence.jsonl"
    minimized_path = output_root / "minimized_evidence.jsonl"
    prompt_path = output_root / "llm_prompt_messages.json"
    traceability_path = output_root / "traceability_report.json"
    scoring_path = output_root / "scoring_results.json"

    evidence_records = _ingest_records(input_path)
    write_jsonl(evidence_path, evidence_records)

    minimized_records = [minimize_evidence_for_llm(record) for record in evidence_records]
    write_jsonl(minimized_path, minimized_records)

    write_prompt_artifact(minimized_records, prompt_path)
    validate_mock_response_file(response_path)
    traceability_result = check_traceability_files(evidence_path, response_path, traceability_path)
    scoring_result = score_files(evidence_path, minimized_path, response_path, traceability_path, scoring_path)

    return {
        "evidence_path": str(evidence_path),
        "minimized_evidence_path": str(minimized_path),
        "prompt_path": str(prompt_path),
        "traceability_path": str(traceability_path),
        "scoring_path": str(scoring_path),
        "traceability_valid": traceability_result["valid"],
        "overall_pass": scoring_result["overall_pass"],
    }


def _ingest_records(input_path: str | Path) -> list[dict[str, Any]]:
    records = []
    for raw_record in load_raw_telemetry(input_path):
        evidence = parse_to_evidence(raw_record)
        labeled = label_evidence_fields(evidence)
        records.append(hash_raw_string_values(labeled))
    return records
