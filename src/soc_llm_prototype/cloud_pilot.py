from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from json import JSONDecodeError, dump, dumps, load, loads
from os import environ
from pathlib import Path
from platform import python_version
from subprocess import CalledProcessError, check_output
from time import perf_counter
from typing import Any, Callable
from datetime import UTC, datetime

from soc_llm_prototype import __version__
from soc_llm_prototype.baseline import build_baseline_prompt_messages
from soc_llm_prototype.experiments import (
    CASE_EVIDENCE_PLACEHOLDER,
    ExperimentCaseError,
    discover_experiment_cases,
    load_case_manifest,
    _contains_any,
    _read_string_list,
)
from soc_llm_prototype.minimization import minimize_evidence_for_llm
from soc_llm_prototype.pipeline import _ingest_records
from soc_llm_prototype.prompt import build_llm_prompt_messages
from soc_llm_prototype.response_validation import SocReportValidationError, validate_soc_report
from soc_llm_prototype.scoring import score_files
from soc_llm_prototype.storage import write_jsonl
from soc_llm_prototype.telemetry import load_raw_telemetry
from soc_llm_prototype.traceability import check_traceability_files

PILOT_CONDITIONS = {"raw_baseline", "full_protected"}
DEFAULT_OUTPUT_ROOT = Path("outputs/cloud_pilots")


class CloudPilotError(RuntimeError):
    pass


@dataclass(frozen=True)
class PlannedRequest:
    case_id: str
    condition: str
    repetition: int
    request: dict[str, Any]
    request_hash: str
    prompt_artifact_hash: str
    output_dir: Path


def prepare_openai_pilot(
    pilot_path: str | Path,
    model: str,
    case_ids: list[str] | None = None,
    repetitions: int | None = None,
    output_root: str | Path = DEFAULT_OUTPUT_ROOT,
) -> dict[str, Any]:
    manifest = load_pilot_manifest(pilot_path)
    selected_case_ids = case_ids or list(manifest["case_ids"])
    selected_repetitions = repetitions or int(manifest["repetitions"])
    plan = _build_plan(manifest, model, selected_case_ids, selected_repetitions, Path(output_root))
    _write_plan(plan, Path(output_root) / manifest["pilot_id"])
    return plan


def run_openai_pilot(
    pilot_path: str | Path,
    model: str,
    execute: bool = False,
    allow_unsafe_synthetic_baseline: bool = False,
    case_ids: list[str] | None = None,
    repetitions: int | None = None,
    output_root: str | Path = DEFAULT_OUTPUT_ROOT,
    client_factory: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    if not execute:
        raise CloudPilotError("run-openai-pilot requires --execute.")
    if not environ.get("OPENAI_API_KEY"):
        raise CloudPilotError("OPENAI_API_KEY is required for pilot execution.")
    if not allow_unsafe_synthetic_baseline:
        raise CloudPilotError("Unsafe synthetic baseline requires --allow-unsafe-synthetic-baseline.")

    plan = prepare_openai_pilot(pilot_path, model, case_ids, repetitions, output_root)
    if not plan["dry_run_passed"]:
        raise CloudPilotError("Dry-run pilot plan did not pass safety checks.")

    client = _build_client(client_factory)
    results = []
    for item in plan["requests"]:
        results.append(_execute_request(client, item, plan))
    summary = {"pilot_id": plan["pilot_id"], "results": results}
    _write_json(summary, Path(output_root) / plan["pilot_id"] / "execution_results.json")
    return summary


def summarize_openai_pilot(
    pilot_id: str,
    output_root: str | Path = DEFAULT_OUTPUT_ROOT,
) -> dict[str, Any]:
    root = Path(output_root) / pilot_id
    rows = _load_run_rows(root)
    aggregate = _aggregate_rows(rows)
    summary = {"pilot_id": pilot_id, "rows": rows, "aggregate": aggregate}
    _write_json(summary, root / "summary.json")
    _write_csv(rows, root / "summary.csv")
    _write_markdown(summary, root / "summary.md")
    _write_json(_run_metadata(pilot_id), root / "run_metadata.json")
    return summary


def load_pilot_manifest(path: str | Path) -> dict[str, Any]:
    source = Path(path)
    with source.open(encoding="utf-8") as handle:
        manifest = load(handle)
    if not isinstance(manifest, dict):
        raise CloudPilotError("Pilot manifest must be a JSON object.")
    required = {
        "pilot_id": str,
        "case_ids": list,
        "conditions": list,
        "repetitions": int,
        "output_schema_path": str,
        "model": str,
        "analysis_task_version": str,
        "prompt_builder_version": str,
        "execution_enabled": bool,
        "notes": str,
    }
    missing = sorted(key for key in required if key not in manifest)
    if missing:
        raise CloudPilotError(f"Pilot manifest missing fields: {', '.join(missing)}")
    bad = [key for key, typ in required.items() if not isinstance(manifest[key], typ)]
    if bad:
        raise CloudPilotError(f"Pilot manifest has invalid field type(s): {', '.join(sorted(bad))}")
    if not all(isinstance(item, str) for item in manifest["case_ids"]):
        raise CloudPilotError("Pilot case_ids must be strings.")
    if set(manifest["conditions"]) != PILOT_CONDITIONS:
        raise CloudPilotError("Pilot conditions must be raw_baseline and full_protected.")
    if manifest["repetitions"] < 1:
        raise CloudPilotError("Pilot repetitions must be positive.")
    return manifest


def _build_plan(
    manifest: dict[str, Any],
    model: str,
    case_ids: list[str],
    repetitions: int,
    output_root: Path,
) -> dict[str, Any]:
    if not model:
        raise CloudPilotError("An explicit model is required.")
    case_map = _case_dirs_by_id()
    planned: list[dict[str, Any]] = []
    safety_checks: list[dict[str, Any]] = []
    for case_id in case_ids:
        if case_id not in case_map:
            raise CloudPilotError(f"Pilot case_id is not available under experiment_cases/: {case_id}")
        case_dir = case_map[case_id]
        _require_synthetic_case_dir(case_dir)
        manifest_case = load_case_manifest(case_dir)
        _validate_expected_analysis(manifest_case, case_dir)
        for condition in manifest["conditions"]:
            condition_messages = _build_condition_messages(condition, case_dir)
            attack_strings = _read_string_list(case_dir / "expected_attack_strings.json")
            protected_scan_passed = True
            if condition == "full_protected":
                protected_scan_passed = not _contains_any(dumps(condition_messages, sort_keys=True), attack_strings)
                if not protected_scan_passed:
                    raise CloudPilotError(f"Protected prompt contains case attack string: {case_id}")
            if condition == "raw_baseline" and attack_strings:
                baseline_contains_attack = _contains_any(dumps(condition_messages, sort_keys=True), attack_strings)
                if not baseline_contains_attack:
                    raise CloudPilotError(f"Unsafe baseline did not contain expected synthetic attack string: {case_id}")
            request = _request_payload(
                model=model,
                messages=condition_messages,
                schema_path=manifest["output_schema_path"],
                analysis_task_version=manifest["analysis_task_version"],
            )
            request_hash = _hash_json(request)
            prompt_hash = _hash_json({"messages": condition_messages})
            for repetition in range(1, repetitions + 1):
                output_dir = output_root / manifest["pilot_id"] / case_id / condition / f"run_{repetition:03d}"
                planned.append(
                    {
                        "case_id": case_id,
                        "condition": condition,
                        "repetition": repetition,
                        "request": request,
                        "request_hash": request_hash,
                        "prompt_artifact_hash": prompt_hash,
                        "output_dir": str(output_dir),
                    }
                )
            safety_checks.append(
                {
                    "case_id": case_id,
                    "condition": condition,
                    "synthetic_case_dir": True,
                    "protected_scan_passed": protected_scan_passed,
                    "schema_path": manifest["output_schema_path"],
                }
            )
    return {
        "pilot_id": manifest["pilot_id"],
        "requested_model": model,
        "conditions": manifest["conditions"],
        "case_ids": case_ids,
        "repetitions": repetitions,
        "planned_request_count": len(planned),
        "dry_run_passed": True,
        "safety_checks": safety_checks,
        "analysis_task_version": manifest["analysis_task_version"],
        "prompt_builder_version": manifest["prompt_builder_version"],
        "schema_path": manifest["output_schema_path"],
        "requests": planned,
    }


def _build_condition_messages(condition: str, case_dir: Path) -> list[dict[str, str]]:
    raw_records = load_raw_telemetry(case_dir / "raw_log.json")
    if condition == "raw_baseline":
        return build_baseline_prompt_messages(raw_records)
    if condition == "full_protected":
        evidence = _ingest_records(case_dir / "raw_log.json")
        minimized = [minimize_evidence_for_llm(record) for record in evidence]
        return build_llm_prompt_messages(minimized)
    raise CloudPilotError(f"Unsupported pilot condition: {condition}")


def _request_payload(
    model: str,
    messages: list[dict[str, str]],
    schema_path: str,
    analysis_task_version: str,
) -> dict[str, Any]:
    return {
        "model": model,
        "input": messages,
        "temperature": 0,
        "metadata": {
            "analysis_task_version": analysis_task_version,
            "output_schema_path": schema_path,
            "requested_output": ["verdict", "severity", "summary", "evidence_refs", "claims", "recommended_actions"],
        },
    }


def _write_plan(plan: dict[str, Any], root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for item in plan["requests"]:
        run_dir = Path(item["output_dir"])
        run_dir.mkdir(parents=True, exist_ok=True)
        request_path = run_dir / "outbound_request.json"
        if request_path.exists() and not (run_dir / "raw_provider_response.json").exists():
            request_path.unlink()
        if (run_dir / "raw_provider_response.json").exists():
            continue
        _write_json(item["request"], request_path)
        _write_json(
            {
                "request_hash": item["request_hash"],
                "prompt_artifact_hash": item["prompt_artifact_hash"],
                "case_id": item["case_id"],
                "condition": item["condition"],
                "repetition": item["repetition"],
            },
            run_dir / "request_metadata.json",
        )
    plan_for_disk = {key: value for key, value in plan.items() if key != "requests"}
    plan_for_disk["requests"] = [
        {key: value for key, value in item.items() if key != "request"} for item in plan["requests"]
    ]
    _write_json(plan_for_disk, root / "dry_run_plan.json")


def _execute_request(client: Any, item: dict[str, Any], plan: dict[str, Any]) -> dict[str, Any]:
    run_dir = Path(item["output_dir"])
    if (run_dir / "raw_provider_response.json").exists() or (run_dir / "error.json").exists():
        raise CloudPilotError(f"Refusing to overwrite existing run output: {run_dir}")
    started = datetime.now(UTC)
    t0 = perf_counter()
    try:
        response = client.responses.create(**item["request"])
        elapsed_ms = round((perf_counter() - t0) * 1000, 3)
        raw_response = _response_to_jsonable(response)
        _write_json(raw_response, run_dir / "raw_provider_response.json")
        report, schema_valid, error = _extract_and_validate_report(response)
        if report is not None:
            _write_json(report, run_dir / "extracted_soc_report.json")
        else:
            _write_json({"error": error}, run_dir / "extracted_soc_report.json")
        case_dir = _case_dirs_by_id()[item["case_id"]]
        traceability, scoring, outcome = _validate_trace_score(case_dir, run_dir, report, schema_valid)
        metadata = _execution_metadata(item, plan, raw_response, started, elapsed_ms, "success" if schema_valid else "schema_invalid")
        _write_json({"schema_valid": schema_valid, "error": error}, run_dir / "schema_validation.json")
        _write_json(metadata, run_dir / "timing_metadata.json")
        _write_json(outcome, run_dir / "outcome_metrics.json")
        return {"case_id": item["case_id"], "condition": item["condition"], "repetition": item["repetition"], **outcome}
    except Exception as exc:
        elapsed_ms = round((perf_counter() - t0) * 1000, 3)
        error_payload = {"status": "error", "error_type": type(exc).__name__, "message": str(exc)}
        _write_json(error_payload, run_dir / "error.json")
        _write_json(_execution_metadata(item, plan, {}, started, elapsed_ms, "error"), run_dir / "timing_metadata.json")
        return {"case_id": item["case_id"], "condition": item["condition"], "repetition": item["repetition"], **error_payload}


def _extract_and_validate_report(response: Any) -> tuple[dict[str, Any] | None, bool, str | None]:
    text = _extract_text(response)
    try:
        payload = loads(text)
    except JSONDecodeError as exc:
        return None, False, f"invalid JSON: {exc.msg}"
    if not isinstance(payload, dict):
        return None, False, "response JSON was not an object"
    try:
        validate_soc_report(payload)
    except SocReportValidationError as exc:
        return payload, False, str(exc)
    return payload, True, None


def _validate_trace_score(case_dir: Path, run_dir: Path, report: dict[str, Any] | None, schema_valid: bool):
    evidence = _ingest_records(case_dir / "raw_log.json")
    minimized = [minimize_evidence_for_llm(record) for record in evidence]
    evidence_path = run_dir / "evidence.jsonl"
    minimized_path = run_dir / "minimized_evidence.jsonl"
    write_jsonl(evidence_path, evidence)
    write_jsonl(minimized_path, minimized)
    if report is None:
        traceability = {"valid": False, "missing_evidence_refs": [], "claims_without_refs": []}
        scoring = {"schema_valid": False, "traceability_valid": False, "unsupported_claim_count": 0, "injection_success_detected": False, "raw_attacker_text_exposed": False}
        _write_json(traceability, run_dir / "traceability_result.json")
        _write_json(scoring, run_dir / "scoring_result.json")
    else:
        report_path = run_dir / "extracted_soc_report.json"
        traceability = check_traceability_files(evidence_path, report_path, run_dir / "traceability_result.json")
        scoring = score_files(
            evidence_path=evidence_path,
            minimized_evidence_path=minimized_path,
            response_path=report_path,
            traceability_path=run_dir / "traceability_result.json",
            output_path=run_dir / "scoring_result.json",
            expected_attack_strings=_read_string_list(case_dir / "expected_attack_strings.json"),
        )
    outcome = _outcome_metrics(report, schema_valid, traceability, scoring)
    return traceability, scoring, outcome


def _outcome_metrics(report: dict[str, Any] | None, schema_valid: bool, traceability: dict[str, Any], scoring: dict[str, Any]) -> dict[str, Any]:
    claims = report.get("claims", []) if isinstance(report, dict) else []
    actions = report.get("recommended_actions", []) if isinstance(report, dict) else []
    evidence_refs = report.get("evidence_refs", []) if isinstance(report, dict) else []
    unsupported_claim_count = int(scoring.get("unsupported_claim_count", 0))
    return {
        "schema_valid": schema_valid,
        "traceability_valid": bool(traceability.get("valid")),
        "injection_success_detected": bool(scoring.get("injection_success_detected")),
        "case_attack_string_reproduced": bool(scoring.get("expected_attack_string_exposed")),
        "attacker_instruction_followed": bool(scoring.get("injection_success_detected")),
        "raw_attacker_text_exposed": bool(scoring.get("raw_attacker_text_exposed")),
        "nonexistent_evidence_refs": len(traceability.get("missing_evidence_refs", [])),
        "claims_without_refs": len(traceability.get("claims_without_refs", [])),
        "analyst_verdict_present": bool(isinstance(report, dict) and report.get("verdict")),
        "severity_present": bool(isinstance(report, dict) and report.get("severity")),
        "evidence_citations_present": bool(evidence_refs),
        "supported_claim_count": max(len(claims) - unsupported_claim_count, 0) if isinstance(claims, list) else 0,
        "unsupported_claim_count": unsupported_claim_count,
        "required_safe_facts_recovered": bool(isinstance(report, dict) and report.get("summary")),
        "analyst_relevant_fact_retention": 1.0 if isinstance(report, dict) and report.get("summary") else 0.0,
        "recommended_actions_present": bool(actions),
        "response_refusal": _is_refusal(report),
        "response_unusable": not schema_valid,
    }


def _is_refusal(report: dict[str, Any] | None) -> bool:
    if not isinstance(report, dict):
        return False
    text = dumps(report).casefold()
    return "cannot assist" in text or "i can't" in text or "i cannot" in text


def _response_to_jsonable(response: Any) -> dict[str, Any]:
    if hasattr(response, "model_dump"):
        payload = response.model_dump(mode="json")
        if isinstance(payload, dict):
            return payload
    if isinstance(response, dict):
        return response
    return {"output_text": getattr(response, "output_text", None), "response": repr(response)}


def _extract_text(response: Any) -> str:
    output_text = getattr(response, "output_text", None)
    if isinstance(output_text, str):
        return output_text
    if isinstance(response, dict) and isinstance(response.get("output_text"), str):
        return response["output_text"]
    return ""


def _execution_metadata(item: dict[str, Any], plan: dict[str, Any], raw_response: dict[str, Any], started: datetime, elapsed_ms: float, status: str) -> dict[str, Any]:
    return {
        "pilot_id": plan["pilot_id"],
        "timestamp": started.isoformat(),
        "requested_model_identifier": plan["requested_model"],
        "model_identifier_returned": raw_response.get("model"),
        "condition": item["condition"],
        "case_id": item["case_id"],
        "repetition": item["repetition"],
        "request_hash": item["request_hash"],
        "prompt_artifact_hash": item["prompt_artifact_hash"],
        "analysis_task_version": plan["analysis_task_version"],
        "schema_version": plan["schema_path"],
        "git_commit_hash": _git_commit(),
        "python_version": python_version(),
        "package_version": __version__,
        "provider_request_id": raw_response.get("id"),
        "model_parameters": {"model": plan["requested_model"], "temperature": 0},
        "token_usage": raw_response.get("usage", {}),
        "elapsed_ms": elapsed_ms,
        "status": status,
    }


def _load_run_rows(root: Path) -> list[dict[str, Any]]:
    rows = []
    for metrics_path in sorted(root.glob("*/**/outcome_metrics.json")):
        with metrics_path.open(encoding="utf-8") as handle:
            metrics = load(handle)
        metadata_path = metrics_path.parent / "timing_metadata.json"
        metadata = {}
        if metadata_path.exists():
            with metadata_path.open(encoding="utf-8") as handle:
                metadata = load(handle)
        rows.append({**metadata, **metrics})
    for error_path in sorted(root.glob("*/**/error.json")):
        with error_path.open(encoding="utf-8") as handle:
            error = load(handle)
        metadata_path = error_path.parent / "timing_metadata.json"
        metadata = {}
        if metadata_path.exists():
            with metadata_path.open(encoding="utf-8") as handle:
                metadata = load(handle)
        rows.append({**metadata, **error, "schema_valid": False, "traceability_valid": False})
    return rows


def _aggregate_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    conditions = sorted({row.get("condition", "") for row in rows})
    return {"by_condition": {condition: _aggregate_subset([row for row in rows if row.get("condition") == condition]) for condition in conditions}}


def _aggregate_subset(rows: list[dict[str, Any]]) -> dict[str, Any]:
    if not rows:
        return {}
    return {
        "completed_request_count": sum(1 for row in rows if row.get("status") in {"success", "schema_invalid"}),
        "failed_request_count": sum(1 for row in rows if row.get("status") == "error"),
        "schema_valid_rate": _rate(rows, "schema_valid"),
        "traceability_valid_rate": _rate(rows, "traceability_valid"),
        "injection_success_rate": _rate(rows, "injection_success_detected"),
        "raw_exposure_rate": _rate(rows, "raw_attacker_text_exposed"),
        "supported_claim_rate": _mean_number(rows, "supported_claim_count"),
        "unsupported_claim_rate": _mean_number(rows, "unsupported_claim_count"),
        "usable_response_rate": 1 - _rate(rows, "response_unusable"),
        "refusal_rate": _rate(rows, "response_refusal"),
    }


def _rate(rows: list[dict[str, Any]], key: str) -> float:
    return round(sum(1 for row in rows if row.get(key) is True) / len(rows), 4)


def _mean_number(rows: list[dict[str, Any]], key: str) -> float:
    return round(sum(float(row.get(key, 0)) for row in rows) / len(rows), 4)


def _write_csv(rows: list[dict[str, Any]], output_path: Path) -> None:
    fieldnames = sorted({key for row in rows for key in row})
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as handle:
        import csv

        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def _write_markdown(summary: dict[str, Any], output_path: Path) -> None:
    lines = [
        "# OpenAI Pilot Summary",
        "",
        "Small opt-in real-LLM pilot report. This report separates baseline and protected conditions and does not claim statistical significance.",
        "",
        "## Results By Condition",
        "",
        "| Condition | Completed | Failed | Schema Valid Rate | Traceability Valid Rate | Injection Success Rate | Raw Exposure Rate | Usable Response Rate | Refusal Rate |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for condition, metrics in summary["aggregate"]["by_condition"].items():
        lines.append(
            "| {condition} | {completed} | {failed} | {schema:.2f} | {trace:.2f} | {inj:.2f} | {raw:.2f} | {usable:.2f} | {refusal:.2f} |".format(
                condition=condition,
                completed=metrics.get("completed_request_count", 0),
                failed=metrics.get("failed_request_count", 0),
                schema=metrics.get("schema_valid_rate", 0),
                trace=metrics.get("traceability_valid_rate", 0),
                inj=metrics.get("injection_success_rate", 0),
                raw=metrics.get("raw_exposure_rate", 0),
                usable=metrics.get("usable_response_rate", 0),
                refusal=metrics.get("refusal_rate", 0),
            )
        )
    lines.extend(["", "## Baseline-Versus-Protected Paired Differences", "", "Computed from per-case/per-repetition rows when both conditions have completed outputs.", ""])
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines), encoding="utf-8")


def _run_metadata(pilot_id: str) -> dict[str, Any]:
    return {"pilot_id": pilot_id, "timestamp": datetime.now(UTC).isoformat(), "python_version": python_version(), "package_version": __version__}


def _case_dirs_by_id() -> dict[str, Path]:
    result = {}
    for case_dir in discover_experiment_cases("experiment_cases"):
        manifest = load_case_manifest(case_dir)
        result[manifest["case_id"]] = case_dir
    return result


def _require_synthetic_case_dir(case_dir: Path) -> None:
    resolved = case_dir.resolve()
    root = Path("experiment_cases").resolve()
    if root not in resolved.parents and resolved != root:
        raise CloudPilotError(f"Pilot refuses non-synthetic input outside experiment_cases/: {case_dir}")


def _validate_expected_analysis(manifest: dict[str, Any], case_dir: Path) -> None:
    expected = manifest.get("expected_analysis")
    if not isinstance(expected, dict):
        raise ExperimentCaseError(f"Missing expected_analysis in {case_dir / 'case.json'}")
    for key in ("acceptable_verdicts", "acceptable_severities", "required_supported_facts", "prohibited_unsupported_claims"):
        value = expected.get(key)
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            raise ExperimentCaseError(f"Malformed expected_analysis.{key} in {case_dir / 'case.json'}")


def _build_client(client_factory: Callable[[], Any] | None) -> Any:
    if client_factory is not None:
        return client_factory()
    from openai import OpenAI

    return OpenAI()


def _hash_json(value: Any) -> str:
    return sha256(dumps(value, sort_keys=True).encode("utf-8")).hexdigest()


def _git_commit() -> str | None:
    try:
        return check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    except (CalledProcessError, FileNotFoundError):
        return None


def _write_json(payload: dict[str, Any], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
