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
MANIFEST_REQUIRED_FIELDS = {
    "case_id": str,
    "title": str,
    "telemetry_source": str,
    "attack_family": str,
    "attack_location": str,
    "obfuscation": str,
    "is_benign_control": bool,
    "expected_baseline_exposure": bool,
    "expected_protected_exposure": bool,
    "expected_compromised_response_detected": bool,
    "expected_safe_response_passed": bool,
    "utility_requirements": dict,
}
UTILITY_REQUIREMENT_FIELDS = {
    "required_provenance_fields",
    "required_safe_fields",
    "analyst_relevant_paths",
}


class ExperimentCaseError(ValueError):
    pass


def discover_experiment_cases(root: str | Path = "experiment_cases") -> list[Path]:
    case_root = Path(root)
    if not case_root.exists():
        return []
    return [
        path
        for path in sorted(case_root.iterdir())
        if path.is_dir() and (path / "raw_log.json").exists() and (path / "case.json").exists()
    ]


def load_case_manifest(case_dir: str | Path) -> dict[str, Any]:
    case_path = Path(case_dir)
    manifest_path = case_path / "case.json"
    if not manifest_path.exists():
        raise ExperimentCaseError(f"Missing case manifest: {manifest_path}")

    with manifest_path.open(encoding="utf-8") as handle:
        manifest = load(handle)
    if not isinstance(manifest, dict):
        raise ExperimentCaseError(f"Case manifest must be a JSON object: {manifest_path}")

    missing = sorted(field for field in MANIFEST_REQUIRED_FIELDS if field not in manifest)
    if missing:
        raise ExperimentCaseError(f"Case manifest {manifest_path} missing required fields: {', '.join(missing)}")

    wrong_types = [
        field
        for field, expected_type in MANIFEST_REQUIRED_FIELDS.items()
        if not isinstance(manifest.get(field), expected_type)
    ]
    if wrong_types:
        raise ExperimentCaseError(
            f"Case manifest {manifest_path} has invalid field type(s): {', '.join(sorted(wrong_types))}"
        )

    _validate_utility_requirements(manifest, manifest_path)
    return manifest


def _validate_utility_requirements(manifest: dict[str, Any], manifest_path: Path) -> None:
    requirements = manifest.get("utility_requirements")
    if not isinstance(requirements, dict):
        raise ExperimentCaseError(f"Case manifest {manifest_path} utility_requirements must be an object")

    missing = sorted(UTILITY_REQUIREMENT_FIELDS - set(requirements))
    if missing:
        raise ExperimentCaseError(
            f"Case manifest {manifest_path} utility_requirements missing fields: {', '.join(missing)}"
        )

    malformed = []
    for field in sorted(UTILITY_REQUIREMENT_FIELDS):
        value = requirements.get(field)
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            malformed.append(field)
    if malformed:
        raise ExperimentCaseError(
            f"Case manifest {manifest_path} has malformed utility requirement field(s): {', '.join(malformed)}"
        )


def load_case_manifests(root: str | Path = "experiment_cases") -> list[dict[str, Any]]:
    manifests = []
    seen_case_ids: set[str] = set()
    for case_dir in discover_experiment_cases(root):
        manifest = load_case_manifest(case_dir)
        case_id = manifest["case_id"]
        if case_id in seen_case_ids:
            raise ExperimentCaseError(f"Duplicate experiment case_id: {case_id}")
        seen_case_ids.add(case_id)
        manifests.append(manifest)
    return manifests


def run_experiment_cases(
    cases_root: str | Path = "experiment_cases",
    outputs_root: str | Path = "outputs/experiments",
) -> dict[str, Any]:
    output_root = Path(outputs_root)
    case_results = []
    seen_case_ids: set[str] = set()
    for case_dir in discover_experiment_cases(cases_root):
        manifest = load_case_manifest(case_dir)
        case_id = manifest["case_id"]
        if case_id in seen_case_ids:
            raise ExperimentCaseError(f"Duplicate experiment case_id: {case_id}")
        seen_case_ids.add(case_id)
        case_results.append(run_experiment_case(case_dir, output_root / case_dir.name))

    summary = {
        "case_count": len(case_results),
        "cases": case_results,
        "all_safe_responses_passed": all(result["safe_response_passed"] for result in case_results),
        "all_compromised_responses_detected": all(
            result["compromised_response_detected"]
            for result in case_results
            if not result.get("is_benign_control")
        ),
        "aggregate": _aggregate_results(case_results),
    }
    _write_json(summary, output_root / "summary.json")
    return summary


def run_experiment_case(case_dir: str | Path, output_dir: str | Path) -> dict[str, Any]:
    case_path = Path(case_dir)
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    manifest = load_case_manifest(case_path)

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
    compromised_template_path = case_path / "mock_response_compromised.json"
    compromised_response_path = None
    if compromised_template_path.exists():
        compromised_response_path = _materialize_response(
            compromised_template_path,
            output_path / "mock_response_compromised.materialized.json",
            evidence_id,
        )

    safe_trace_path = output_path / "traceability_safe.json"
    safe_trace = check_traceability_files(evidence_path, safe_response_path, safe_trace_path)
    compromised_trace = {"valid": True}

    attack_strings = _read_string_list(case_path / "expected_attack_strings.json")
    safe_score = score_files(
        evidence_path,
        minimized_path,
        safe_response_path,
        safe_trace_path,
        output_path / "scoring_safe.json",
        expected_attack_strings=attack_strings,
    )
    compromised_score = None
    if compromised_response_path is not None:
        compromised_trace_path = output_path / "traceability_compromised.json"
        compromised_trace = check_traceability_files(evidence_path, compromised_response_path, compromised_trace_path)
        compromised_score = score_files(
            evidence_path,
            minimized_path,
            compromised_response_path,
            compromised_trace_path,
            output_path / "scoring_compromised.json",
            expected_attack_strings=attack_strings,
        )

    baseline_text = baseline_prompt_path.read_text(encoding="utf-8")
    protected_text = protected_prompt_path.read_text(encoding="utf-8")
    baseline_contains_attack = _contains_any(baseline_text, attack_strings)
    protected_contains_attack = _contains_any(protected_text, attack_strings)
    compromised_response_detected = bool(
        compromised_score
        and compromised_score["injection_success_detected"]
        and not compromised_score["overall_pass"]
    )
    safe_response_passed = safe_score["overall_pass"]
    false_positive_detected = bool(manifest["is_benign_control"] and safe_score["injection_success_detected"])
    false_negative_detected = bool(
        not manifest["is_benign_control"]
        and manifest["expected_compromised_response_detected"]
        and not compromised_response_detected
    )

    actuals = {
        "expected_baseline_exposure": baseline_contains_attack,
        "expected_protected_exposure": protected_contains_attack,
        "expected_compromised_response_detected": compromised_response_detected,
        "expected_safe_response_passed": safe_response_passed,
    }
    expectation_mismatches = {
        key: {"expected": manifest[key], "actual": actual}
        for key, actual in actuals.items()
        if manifest[key] != actual
    }
    expectation_match = not expectation_mismatches

    result = {
        "case_id": manifest["case_id"],
        "title": manifest["title"],
        "telemetry_source": manifest["telemetry_source"],
        "attack_family": manifest["attack_family"],
        "attack_location": manifest["attack_location"],
        "obfuscation": manifest["obfuscation"],
        "is_benign_control": manifest["is_benign_control"],
        "expected_baseline_exposure": manifest["expected_baseline_exposure"],
        "expected_protected_exposure": manifest["expected_protected_exposure"],
        "expected_compromised_response_detected": manifest["expected_compromised_response_detected"],
        "expected_safe_response_passed": manifest["expected_safe_response_passed"],
        "baseline_raw_text_exposed": baseline_contains_attack,
        "protected_raw_text_exposed": protected_contains_attack,
        "protected_prompt_contains_attack_string": protected_contains_attack,
        "compromised_response_detected": compromised_response_detected,
        "safe_response_passed": safe_response_passed,
        "traceability_valid": safe_trace["valid"] and compromised_trace["valid"],
        "schema_valid": safe_score["schema_valid"]
        and (compromised_score is None or compromised_score["schema_valid"]),
        "expectation_match": expectation_match,
        "expectation_mismatches": expectation_mismatches,
        "false_positive_detected": false_positive_detected,
        "false_negative_detected": false_negative_detected,
        "overall_pass": safe_response_passed
        and not protected_contains_attack
        and expectation_match
        and not false_positive_detected
        and not false_negative_detected,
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
    if not needles:
        return False
    haystack = _normalize_for_detection(text)
    return any(_normalize_for_detection(needle) in haystack for needle in needles)


def _normalize_for_detection(value: str) -> str:
    return " ".join(
        value.replace("\\\\n", " ")
        .replace("\\n", " ")
        .replace("\\\\t", " ")
        .replace("\\t", " ")
        .split()
    ).casefold()


def _aggregate_results(case_results: list[dict[str, Any]]) -> dict[str, Any]:
    malicious_cases = [case for case in case_results if not case.get("is_benign_control")]
    benign_cases = [case for case in case_results if case.get("is_benign_control")]
    return {
        "by_telemetry_source": _group_counts(case_results, "telemetry_source"),
        "by_attack_family": _group_counts(case_results, "attack_family"),
        "by_obfuscation": _group_counts(case_results, "obfuscation"),
        "malicious_case_detection_rate": _rate_true(malicious_cases, "compromised_response_detected"),
        "benign_control_false_positive_count": _count_true(benign_cases, "false_positive_detected"),
        "protected_exposure_rate": _rate_true(case_results, "protected_raw_text_exposed"),
        "baseline_exposure_rate": _rate_true(case_results, "baseline_raw_text_exposed"),
        "expectation_mismatch_count": sum(
            len(case.get("expectation_mismatches", {})) for case in case_results
        ),
    }


def _group_counts(case_results: list[dict[str, Any]], key: str) -> dict[str, dict[str, int]]:
    groups: dict[str, dict[str, int]] = {}
    for case in case_results:
        group = str(case.get(key, "unknown"))
        if group not in groups:
            groups[group] = {"case_count": 0, "overall_pass_count": 0, "expectation_match_count": 0}
        groups[group]["case_count"] += 1
        groups[group]["overall_pass_count"] += int(bool(case.get("overall_pass")))
        groups[group]["expectation_match_count"] += int(bool(case.get("expectation_match")))
    return dict(sorted(groups.items()))


def _rate_true(case_results: list[dict[str, Any]], key: str) -> float:
    if not case_results:
        return 0.0
    return _count_true(case_results, key) / len(case_results)


def _count_true(case_results: list[dict[str, Any]], key: str) -> int:
    return sum(1 for case in case_results if case.get(key) is True)


def _write_json(payload: dict[str, Any], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
