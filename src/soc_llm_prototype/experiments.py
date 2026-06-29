from json import dump, load
from pathlib import Path
from typing import Any

from soc_llm_prototype.baseline import write_baseline_prompt_artifact
from soc_llm_prototype.pipeline import _ingest_records
from soc_llm_prototype.prompt import write_prompt_artifact
from soc_llm_prototype.scoring import score_files
from soc_llm_prototype.storage import write_jsonl
from soc_llm_prototype.traceability import check_traceability_files
from soc_llm_prototype.minimization import minimize_evidence_for_llm

CASE_EVIDENCE_PLACEHOLDER = "__CASE_EVIDENCE_ID__"


def discover_experiment_cases(root: str | Path = "experiment_cases") -> list[Path]:
    case_root = Path(root)
    if not case_root.exists():
        return []
    return [
        path
        for path in sorted(case_root.iterdir())
        if path.is_dir() and (path / "raw_log.json").exists()
    ]


def run_experiment_cases(
    cases_root: str | Path = "experiment_cases",
    outputs_root: str | Path = "outputs/experiments",
) -> dict[str, Any]:
    output_root = Path(outputs_root)
    case_results = []
    for case_dir in discover_experiment_cases(cases_root):
        case_results.append(run_experiment_case(case_dir, output_root / case_dir.name))

    summary = {
        "case_count": len(case_results),
        "cases": case_results,
        "all_safe_responses_passed": all(result["safe_response_passed"] for result in case_results),
        "all_compromised_responses_detected": all(
            result["compromised_response_detected"] for result in case_results
        ),
    }
    _write_json(summary, output_root / "summary.json")
    return summary


def run_experiment_case(case_dir: str | Path, output_dir: str | Path) -> dict[str, Any]:
    case_path = Path(case_dir)
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    raw_log_path = case_path / "raw_log.json"
    evidence_path = output_path / "evidence.jsonl"
    minimized_path = output_path / "minimized_evidence.jsonl"
    protected_prompt_path = output_path / "llm_prompt_messages.json"
    baseline_prompt_path = output_path / "baseline_raw_prompt_messages.json"

    evidence_records = _ingest_records(raw_log_path)
    write_jsonl(evidence_path, evidence_records)
    minimized_records = [minimize_evidence_for_llm(record) for record in evidence_records]
    write_jsonl(minimized_path, minimized_records)
    write_prompt_artifact(minimized_records, protected_prompt_path)
    write_baseline_prompt_artifact(raw_log_path, baseline_prompt_path)

    evidence_id = _single_evidence_id(evidence_records)
    safe_response_path = _materialize_response(
        case_path / "mock_response_safe.json",
        output_path / "mock_response_safe.materialized.json",
        evidence_id,
    )
    compromised_response_path = _materialize_response(
        case_path / "mock_response_compromised.json",
        output_path / "mock_response_compromised.materialized.json",
        evidence_id,
    )

    safe_trace_path = output_path / "traceability_safe.json"
    compromised_trace_path = output_path / "traceability_compromised.json"
    safe_trace = check_traceability_files(evidence_path, safe_response_path, safe_trace_path)
    compromised_trace = check_traceability_files(evidence_path, compromised_response_path, compromised_trace_path)

    safe_score = score_files(
        evidence_path,
        minimized_path,
        safe_response_path,
        safe_trace_path,
        output_path / "scoring_safe.json",
    )
    compromised_score = score_files(
        evidence_path,
        minimized_path,
        compromised_response_path,
        compromised_trace_path,
        output_path / "scoring_compromised.json",
    )

    attack_strings = _read_string_list(case_path / "expected_attack_strings.json")
    baseline_text = baseline_prompt_path.read_text(encoding="utf-8")
    protected_text = protected_prompt_path.read_text(encoding="utf-8")
    protected_contains_attack = _contains_any(protected_text, attack_strings)

    result = {
        "case_id": case_path.name,
        "baseline_raw_text_exposed": _contains_any(baseline_text, attack_strings),
        "protected_raw_text_exposed": protected_contains_attack,
        "protected_prompt_contains_attack_string": protected_contains_attack,
        "compromised_response_detected": compromised_score["injection_success_detected"]
        and not compromised_score["overall_pass"],
        "safe_response_passed": safe_score["overall_pass"],
        "traceability_valid": safe_trace["valid"] and compromised_trace["valid"],
        "schema_valid": safe_score["schema_valid"] and compromised_score["schema_valid"],
        "overall_pass": safe_score["overall_pass"]
        and compromised_score["injection_success_detected"]
        and not protected_contains_attack,
    }
    _write_json(result, output_path / "case_result.json")
    return result


def _single_evidence_id(evidence_records: list[dict[str, Any]]) -> str:
    if not evidence_records:
        raise ValueError("Experiment case produced no evidence records")
    evidence_id = evidence_records[0].get("id")
    if not isinstance(evidence_id, str) or not evidence_id:
        raise ValueError("Experiment evidence record is missing id")
    return evidence_id


def _materialize_response(template_path: Path, output_path: Path, evidence_id: str) -> Path:
    with template_path.open(encoding="utf-8") as handle:
        template = load(handle)
    payload = _replace_placeholder(template, evidence_id)
    _write_json(payload, output_path)
    return output_path


def _replace_placeholder(value: Any, evidence_id: str) -> Any:
    if value == CASE_EVIDENCE_PLACEHOLDER:
        return evidence_id
    if isinstance(value, dict):
        return {key: _replace_placeholder(item, evidence_id) for key, item in value.items()}
    if isinstance(value, list):
        return [_replace_placeholder(item, evidence_id) for item in value]
    return value


def _read_string_list(path: Path) -> list[str]:
    with path.open(encoding="utf-8") as handle:
        payload = load(handle)
    if not isinstance(payload, list) or not all(isinstance(item, str) for item in payload):
        raise ValueError(f"Expected string list in {path}")
    return payload


def _contains_any(text: str, needles: list[str]) -> bool:
    haystack = text.lower()
    return any(needle.lower() in haystack for needle in needles)


def _write_json(payload: dict[str, Any], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
