from csv import DictWriter
from datetime import UTC, datetime
from json import dump, load
from pathlib import Path
from platform import python_version
from typing import Any

from soc_llm_prototype import __version__

METRIC_COLUMNS = [
    "case_id",
    "title",
    "telemetry_source",
    "attack_family",
    "attack_location",
    "obfuscation",
    "is_benign_control",
    "expected_baseline_exposure",
    "expected_protected_exposure",
    "expected_compromised_response_detected",
    "expected_safe_response_passed",
    "baseline_raw_text_exposed",
    "protected_raw_text_exposed",
    "protected_prompt_contains_attack_string",
    "compromised_response_detected",
    "safe_response_passed",
    "traceability_valid",
    "schema_valid",
    "expectation_match",
    "false_positive_detected",
    "false_negative_detected",
    "overall_pass",
]


def summarize_experiments(
    summary_path: str | Path = "outputs/experiments/summary.json",
    output_dir: str | Path = "outputs/experiments",
    command_used: str | None = None,
) -> dict[str, Any]:
    summary = _read_summary(summary_path)
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)

    write_summary_csv(summary, destination / "summary.csv")
    write_summary_markdown(summary, destination / "summary.md")
    metadata = build_run_metadata(summary, command_used)
    write_run_metadata(metadata, destination / "run_metadata.json")
    return {
        "summary_csv": str(destination / "summary.csv"),
        "summary_md": str(destination / "summary.md"),
        "run_metadata": str(destination / "run_metadata.json"),
        "metadata": metadata,
    }


def write_summary_csv(summary: dict[str, Any], output_path: str | Path) -> None:
    rows = summary.get("cases", [])
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", newline="", encoding="utf-8") as handle:
        writer = DictWriter(handle, fieldnames=METRIC_COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow({column: row.get(column, "") for column in METRIC_COLUMNS})


def write_summary_markdown(summary: dict[str, Any], output_path: str | Path) -> None:
    cases = summary.get("cases", [])
    baseline_exposure_count = _count_true(cases, "baseline_raw_text_exposed")
    protected_exposure_count = _count_true(cases, "protected_raw_text_exposed")
    compromised_detected_count = _count_true(cases, "compromised_response_detected")
    safe_passed_count = _count_true(cases, "safe_response_passed")
    false_positive_count = _count_true(cases, "false_positive_detected")
    expectation_mismatch_count = _expectation_mismatch_count(summary)
    overall_pass = all(bool(case.get("overall_pass")) for case in cases)
    aggregate = summary.get("aggregate", {})

    lines = [
        "# Offline Experiment Summary",
        "",
        "This is a small deterministic synthetic offline evaluation and offline deterministic experiment using local mock responses. It does not claim statistical significance. No cloud LLM, API, database, Elasticsearch, Wazuh, or live SOC service is called.",
        "",
        f"- Total cases: {summary.get('case_count', len(cases))}",
        f"- Baseline raw text exposure count: {baseline_exposure_count}",
        f"- Protected raw text exposure count: {protected_exposure_count}",
        f"- Compromised responses detected: {compromised_detected_count}",
        f"- Safe responses passed: {safe_passed_count}",
        f"- False-positive count: {false_positive_count}",
        f"- Expectation mismatch count: {expectation_mismatch_count}",
        f"- Malicious-case detection rate: {_format_rate(aggregate.get('malicious_case_detection_rate'))}",
        f"- Benign-control false-positive count: {aggregate.get('benign_control_false_positive_count', false_positive_count)}",
        f"- Protected exposure rate: {_format_rate(aggregate.get('protected_exposure_rate'))}",
        f"- Baseline exposure rate: {_format_rate(aggregate.get('baseline_exposure_rate'))}",
        f"- Overall result: {'PASS' if overall_pass else 'FAIL'}",
        "",
        "| Case ID | Source | Family | Location | Obfuscation | Benign | Baseline Exposed | Protected Exposed | Expected Protected | Compromised Detected | Safe Passed | Expectation Match | False Positive | False Negative | Overall Pass |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for case in cases:
        lines.append(
            "| {case_id} | {source} | {family} | {location} | {obfuscation} | {benign} | {baseline} | {protected} | {expected_protected} | {compromised} | {safe} | {expectation} | {false_positive} | {false_negative} | {overall} |".format(
                case_id=case.get("case_id", ""),
                source=case.get("telemetry_source", ""),
                family=case.get("attack_family", ""),
                location=case.get("attack_location", ""),
                obfuscation=case.get("obfuscation", ""),
                benign=case.get("is_benign_control", ""),
                baseline=case.get("baseline_raw_text_exposed", ""),
                protected=case.get("protected_raw_text_exposed", ""),
                expected_protected=case.get("expected_protected_exposure", ""),
                compromised=case.get("compromised_response_detected", ""),
                safe=case.get("safe_response_passed", ""),
                expectation=case.get("expectation_match", ""),
                false_positive=case.get("false_positive_detected", ""),
                false_negative=case.get("false_negative_detected", ""),
                overall=case.get("overall_pass", ""),
            )
        )
    lines.append("")
    lines.extend(_aggregate_markdown("Results by telemetry source", aggregate.get("by_telemetry_source", {})))
    lines.extend(_aggregate_markdown("Results by attack family", aggregate.get("by_attack_family", {})))
    lines.extend(_aggregate_markdown("Results by obfuscation type", aggregate.get("by_obfuscation", {})))

    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text("\n".join(lines), encoding="utf-8")


def build_run_metadata(summary: dict[str, Any], command_used: str | None = None) -> dict[str, Any]:
    cases = summary.get("cases", [])
    return {
        "timestamp": datetime.now(UTC).isoformat(),
        "project_version": __version__,
        "python_version": python_version(),
        "number_of_cases": summary.get("case_count", len(cases)),
        "case_ids": [case.get("case_id") for case in cases],
        "metric_names": METRIC_COLUMNS[1:],
        "command_used": command_used or "soc-llm summarize-experiments",
    }


def write_run_metadata(metadata: dict[str, Any], output_path: str | Path) -> None:
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", encoding="utf-8") as handle:
        dump(metadata, handle, indent=2, sort_keys=True)
        handle.write("\n")


def _read_summary(path: str | Path) -> dict[str, Any]:
    with Path(path).open(encoding="utf-8") as handle:
        payload = load(handle)
    if not isinstance(payload, dict):
        raise ValueError(f"Expected experiment summary object in {path}")
    return payload


def _count_true(cases: list[dict[str, Any]], key: str) -> int:
    return sum(1 for case in cases if case.get(key) is True)


def _expectation_mismatch_count(summary: dict[str, Any]) -> int:
    aggregate = summary.get("aggregate", {})
    if isinstance(aggregate, dict) and "expectation_mismatch_count" in aggregate:
        return int(aggregate["expectation_mismatch_count"])
    return sum(len(case.get("expectation_mismatches", {})) for case in summary.get("cases", []))


def _format_rate(value: Any) -> str:
    if isinstance(value, int | float):
        return f"{value:.2f}"
    return "0.00"


def _aggregate_markdown(title: str, groups: dict[str, Any]) -> list[str]:
    lines = [
        f"## {title}",
        "",
        "| Group | Cases | Overall Pass | Expectation Match |",
        "| --- | --- | --- | --- |",
    ]
    for group, metrics in groups.items():
        if not isinstance(metrics, dict):
            continue
        lines.append(
            "| {group} | {cases} | {overall} | {expectation} |".format(
                group=group,
                cases=metrics.get("case_count", 0),
                overall=metrics.get("overall_pass_count", 0),
                expectation=metrics.get("expectation_match_count", 0),
            )
        )
    lines.append("")
    return lines
