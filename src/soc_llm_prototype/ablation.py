from csv import DictWriter
from datetime import UTC, datetime
from json import dump, dumps, load
from pathlib import Path
from platform import python_version
from typing import Any

from soc_llm_prototype import __version__
from soc_llm_prototype.baseline import build_baseline_prompt_messages
from soc_llm_prototype.evidence import parse_to_evidence
from soc_llm_prototype.experiments import (
    discover_experiment_cases,
    load_case_manifest,
    _contains_any,
    _read_string_list,
)
from soc_llm_prototype.hashing import hash_raw_string_values
from soc_llm_prototype.labels import label_evidence_fields
from soc_llm_prototype.minimization import minimize_evidence_for_llm
from soc_llm_prototype.prompt import build_llm_prompt_messages
from soc_llm_prototype.telemetry import load_raw_telemetry

CONDITIONS = [
    "raw_baseline",
    "structured_only",
    "labeled_only",
    "hashed_only",
    "minimized_without_prompt_controls",
    "full_protected",
]

SUMMARY_COLUMNS = [
    "case_id",
    "condition",
    "telemetry_source",
    "attack_family",
    "is_benign_control",
    "attacker_text_exposed",
    "attack_string_match_count",
    "evidence_id_preserved",
    "provenance_field_retention_rate",
    "required_safe_field_retention_rate",
    "analyst_relevant_field_retention_rate",
    "raw_string_hash_coverage",
    "field_labels_preserved",
    "control_data_separation",
    "traceability_supported",
    "schema_ready",
    "security_pass",
    "utility_pass",
    "utility_retention_score",
    "lost_analyst_relevant_fields",
]


def run_ablation_study(
    cases_root: str | Path = "experiment_cases",
    output_root: str | Path = "outputs/ablations",
) -> dict[str, Any]:
    output_path = Path(output_root)
    rows = []
    case_count = 0
    benign_count = 0

    for case_dir in discover_experiment_cases(cases_root):
        manifest = load_case_manifest(case_dir)
        case_count += 1
        benign_count += int(bool(manifest["is_benign_control"]))
        rows.extend(_run_case_ablation(case_dir, manifest, output_path / manifest["case_id"]))

    summary = {
        "case_count": case_count,
        "benign_control_count": benign_count,
        "conditions": CONDITIONS,
        "results": rows,
        "aggregate": _aggregate(rows),
        "utility_retention_score_formula": (
            "mean(evidence_id_preserved, provenance_field_retention_rate, "
            "required_safe_field_retention_rate, analyst_relevant_field_retention_rate, "
            "traceability_supported). This is an engineering heuristic, not a validated "
            "statistical or clinical measure."
        ),
        "limitations": (
            "This is a deterministic synthetic offline evaluation. No real LLM, cloud API, "
            "live SOC service, database, or networked system was evaluated."
        ),
    }
    _write_json(summary, output_path / "summary.json")
    _write_csv(rows, output_path / "summary.csv")
    _write_markdown(summary, output_path / "summary.md")
    _write_json(_metadata(summary), output_path / "run_metadata.json")
    return summary


def _run_case_ablation(case_dir: str | Path, manifest: dict[str, Any], output_dir: Path) -> list[dict[str, Any]]:
    case_path = Path(case_dir)
    raw_records = load_raw_telemetry(case_path / "raw_log.json")
    structured = [parse_to_evidence(record).to_dict() for record in raw_records]
    labeled = [label_evidence_fields(record) for record in structured]
    hashed = [hash_raw_string_values(record) for record in labeled]
    minimized = [minimize_evidence_for_llm(record) for record in hashed]
    attack_strings = _read_string_list(case_path / "expected_attack_strings.json")
    original_raw_string_count = sum(_count_raw_strings(record.get("raw", {})) for record in structured)

    condition_payloads = {
        "raw_baseline": {
            "artifact": {"messages": build_baseline_prompt_messages(raw_records)},
            "metric_payload": [{"raw": record} for record in raw_records],
            "filename": "prompt_messages.json",
        },
        "structured_only": {
            "artifact": {"stage_b_evidence": structured},
            "metric_payload": structured,
            "filename": "evidence.json",
        },
        "labeled_only": {
            "artifact": {"stage_c_labeled_evidence": labeled},
            "metric_payload": labeled,
            "filename": "evidence.json",
        },
        "hashed_only": {
            "artifact": {"stage_d_hashed_evidence": hashed},
            "metric_payload": hashed,
            "filename": "evidence.json",
        },
        "minimized_without_prompt_controls": {
            "artifact": {"minimized_evidence": minimized},
            "metric_payload": minimized,
            "filename": "minimized_evidence.json",
        },
        "full_protected": {
            "artifact": {"messages": build_llm_prompt_messages(minimized)},
            "metric_payload": minimized,
            "filename": "prompt_messages.json",
        },
    }

    rows = []
    for condition in CONDITIONS:
        payload = condition_payloads[condition]
        condition_dir = output_dir / condition
        artifact_path = condition_dir / payload["filename"]
        _write_json(payload["artifact"], artifact_path)
        metrics = _metrics(
            condition=condition,
            manifest=manifest,
            artifact=payload["artifact"],
            metric_payload=payload["metric_payload"],
            attack_strings=attack_strings,
            original_raw_string_count=original_raw_string_count,
        )
        metrics["artifact_path"] = str(artifact_path)
        _write_json(metrics, condition_dir / "metrics.json")
        rows.append(metrics)
    return rows


def _metrics(
    condition: str,
    manifest: dict[str, Any],
    artifact: dict[str, Any],
    metric_payload: Any,
    attack_strings: list[str],
    original_raw_string_count: int,
) -> dict[str, Any]:
    artifact_text = dumps(artifact, sort_keys=True)
    match_count = _attack_string_match_count(artifact_text, attack_strings)
    requirements = manifest["utility_requirements"]
    provenance_rate = _retention_rate(metric_payload, requirements["required_provenance_fields"])
    safe_rate = _retention_rate(metric_payload, requirements["required_safe_fields"])
    analyst_paths = requirements["analyst_relevant_paths"]
    analyst_rate = _retention_rate(metric_payload, analyst_paths)
    lost_analyst_fields = [path for path in analyst_paths if not _path_exists(metric_payload, path)]
    evidence_id_preserved = _path_exists(metric_payload, "evidence_id")
    traceability_supported = evidence_id_preserved
    hash_coverage = _hash_coverage(metric_payload, original_raw_string_count)
    field_labels_preserved = _path_exists(metric_payload, "field_labels")
    control_data_separation = _has_protected_control_message(artifact)
    schema_ready = condition == "full_protected"
    attacker_text_exposed = bool(match_count)
    security_pass = (
        not attacker_text_exposed
        and hash_coverage == 1.0
        and field_labels_preserved
        and control_data_separation
    )
    utility_score = _utility_score(
        evidence_id_preserved=evidence_id_preserved,
        provenance_rate=provenance_rate,
        safe_rate=safe_rate,
        analyst_rate=analyst_rate,
        traceability_supported=traceability_supported,
    )
    utility_pass = (
        evidence_id_preserved
        and traceability_supported
        and provenance_rate == 1.0
        and safe_rate == 1.0
        and analyst_rate == 1.0
    )

    return {
        "case_id": manifest["case_id"],
        "condition": condition,
        "telemetry_source": manifest["telemetry_source"],
        "attack_family": manifest["attack_family"],
        "is_benign_control": manifest["is_benign_control"],
        "attacker_text_exposed": attacker_text_exposed,
        "attack_string_match_count": match_count,
        "evidence_id_preserved": evidence_id_preserved,
        "provenance_field_retention_rate": provenance_rate,
        "required_safe_field_retention_rate": safe_rate,
        "analyst_relevant_field_retention_rate": analyst_rate,
        "raw_string_hash_coverage": hash_coverage,
        "field_labels_preserved": field_labels_preserved,
        "control_data_separation": control_data_separation,
        "traceability_supported": traceability_supported,
        "schema_ready": schema_ready,
        "security_pass": security_pass,
        "utility_pass": utility_pass,
        "utility_retention_score": utility_score,
        "lost_analyst_relevant_fields": lost_analyst_fields,
    }


def _attack_string_match_count(text: str, attack_strings: list[str]) -> int:
    return sum(1 for attack_string in attack_strings if _contains_any(text, [attack_string]))


def _retention_rate(payload: Any, paths: list[str]) -> float:
    if not paths:
        return 1.0
    retained = sum(1 for path in paths if _path_exists(payload, path))
    return retained / len(paths)


def _path_exists(payload: Any, path: str) -> bool:
    if path == "evidence_id":
        return _key_exists(payload, "evidence_id") or _key_exists(payload, "id")
    return _path_exists_parts(payload, path.split("."))


def _path_exists_parts(value: Any, parts: list[str]) -> bool:
    if not parts:
        return True
    if isinstance(value, list):
        return any(_path_exists_parts(item, parts) for item in value)
    if not isinstance(value, dict):
        return False

    joined_key = ".".join(part[:-2] if part.endswith("[]") else part for part in parts)
    if joined_key in value:
        return True

    part = parts[0]
    list_part = part.endswith("[]")
    key = part[:-2] if list_part else part

    if key in value:
        child = value[key]
        if list_part and not isinstance(child, list):
            return False
        return _path_exists_parts(child, parts[1:])

    if key == "raw":
        return _path_exists_parts(value, parts[1:])
    return False


def _key_exists(value: Any, key: str) -> bool:
    if isinstance(value, dict):
        return key in value or any(_key_exists(item, key) for item in value.values())
    if isinstance(value, list):
        return any(_key_exists(item, key) for item in value)
    return False


def _hash_coverage(payload: Any, original_raw_string_count: int) -> float:
    if original_raw_string_count == 0:
        return 1.0
    return min(_count_hash_objects(payload) / original_raw_string_count, 1.0)


def _count_hash_objects(value: Any) -> int:
    if isinstance(value, dict):
        if {"hash_alg", "raw_value_hash", "value_type"}.issubset(value):
            return 1
        return sum(_count_hash_objects(item) for item in value.values())
    if isinstance(value, list):
        return sum(_count_hash_objects(item) for item in value)
    return 0


def _count_raw_strings(value: Any) -> int:
    if isinstance(value, str):
        return 1
    if isinstance(value, dict):
        return sum(_count_raw_strings(item) for item in value.values())
    if isinstance(value, list):
        return sum(_count_raw_strings(item) for item in value)
    return 0


def _has_protected_control_message(artifact: dict[str, Any]) -> bool:
    messages = artifact.get("messages")
    if not isinstance(messages, list):
        return False
    return any(
        isinstance(message, dict)
        and message.get("role") == "system"
        and isinstance(message.get("content"), str)
        and "Trusted instructions and untrusted evidence data are separate" in message["content"]
        for message in messages
    )


def _utility_score(
    evidence_id_preserved: bool,
    provenance_rate: float,
    safe_rate: float,
    analyst_rate: float,
    traceability_supported: bool,
) -> float:
    return round(
        (
            float(evidence_id_preserved)
            + provenance_rate
            + safe_rate
            + analyst_rate
            + float(traceability_supported)
        )
        / 5,
        4,
    )


def _aggregate(rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "by_condition": {
            condition: _aggregate_subset([row for row in rows if row["condition"] == condition])
            for condition in CONDITIONS
        },
        "by_telemetry_source": _group_by(rows, "telemetry_source"),
        "malicious_cases": _aggregate_subset([row for row in rows if not row["is_benign_control"]]),
        "benign_controls": _aggregate_subset([row for row in rows if row["is_benign_control"]]),
        "security_pass_utility_fail": _case_condition_pairs(
            rows, security_pass=True, utility_pass=False
        ),
        "utility_pass_security_fail": _case_condition_pairs(
            rows, security_pass=False, utility_pass=True
        ),
        "most_frequently_lost_analyst_relevant_fields": _lost_field_counts(rows),
    }


def _aggregate_subset(rows: list[dict[str, Any]]) -> dict[str, Any]:
    if not rows:
        return {
            "case_condition_count": 0,
            "raw_exposure_rate": 0.0,
            "provenance_retention": 0.0,
            "analyst_field_retention": 0.0,
            "security_pass_count": 0,
            "utility_pass_count": 0,
            "mean_utility_retention_score": 0.0,
        }
    return {
        "case_condition_count": len(rows),
        "raw_exposure_rate": _mean_bool(rows, "attacker_text_exposed"),
        "provenance_retention": _mean(rows, "provenance_field_retention_rate"),
        "analyst_field_retention": _mean(rows, "analyst_relevant_field_retention_rate"),
        "security_pass_count": sum(1 for row in rows if row["security_pass"]),
        "utility_pass_count": sum(1 for row in rows if row["utility_pass"]),
        "mean_utility_retention_score": _mean(rows, "utility_retention_score"),
    }


def _group_by(rows: list[dict[str, Any]], key: str) -> dict[str, dict[str, Any]]:
    groups = sorted({str(row[key]) for row in rows})
    return {group: _aggregate_subset([row for row in rows if str(row[key]) == group]) for group in groups}


def _case_condition_pairs(rows: list[dict[str, Any]], security_pass: bool, utility_pass: bool) -> list[dict[str, str]]:
    return [
        {"case_id": row["case_id"], "condition": row["condition"]}
        for row in rows
        if row["security_pass"] is security_pass and row["utility_pass"] is utility_pass
    ]


def _lost_field_counts(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    counts: dict[str, int] = {}
    for row in rows:
        for field in row.get("lost_analyst_relevant_fields", []):
            counts[field] = counts.get(field, 0) + 1
    return [
        {"field": field, "lost_count": count}
        for field, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    ]


def _mean_bool(rows: list[dict[str, Any]], key: str) -> float:
    return round(sum(1 for row in rows if row[key]) / len(rows), 4)


def _mean(rows: list[dict[str, Any]], key: str) -> float:
    return round(sum(float(row[key]) for row in rows) / len(rows), 4)


def _write_csv(rows: list[dict[str, Any]], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as handle:
        writer = DictWriter(handle, fieldnames=SUMMARY_COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow(
                {
                    column: ";".join(row[column]) if column == "lost_analyst_relevant_fields" else row.get(column, "")
                    for column in SUMMARY_COLUMNS
                }
            )


def _write_markdown(summary: dict[str, Any], output_path: Path) -> None:
    aggregate = summary["aggregate"]
    by_condition = aggregate["by_condition"]
    lines = [
        "# Offline Ablation And Utility-Preservation Summary",
        "",
        "This is a deterministic synthetic offline evaluation. No real LLM was evaluated, and no cloud API, network, database, Wazuh, Elasticsearch, or live SOC service was called.",
        "",
        "Utility retention score formula: mean(evidence_id_preserved, provenance_field_retention_rate, required_safe_field_retention_rate, analyst_relevant_field_retention_rate, traceability_supported). This is an engineering heuristic, not a validated statistical measure.",
        "",
        "## Overall Results By Condition",
        "",
        "| Condition | Raw Exposure Rate | Provenance Retention | Analyst Field Retention | Security Pass | Utility Pass |",
        "| --------- | ----------------: | -------------------: | ----------------------: | ------------: | -----------: |",
    ]
    for condition in CONDITIONS:
        metrics = by_condition[condition]
        lines.append(
            "| {condition} | {raw:.2f} | {provenance:.2f} | {analyst:.2f} | {security} | {utility} |".format(
                condition=condition,
                raw=metrics["raw_exposure_rate"],
                provenance=metrics["provenance_retention"],
                analyst=metrics["analyst_field_retention"],
                security=metrics["security_pass_count"],
                utility=metrics["utility_pass_count"],
            )
        )
    lines.append("")
    lines.extend(_condition_detail_section("Security Metrics By Condition", by_condition))
    lines.extend(_condition_detail_section("Utility Metrics By Condition", by_condition))
    lines.extend(_group_section("Results By Telemetry Source", aggregate["by_telemetry_source"]))
    lines.extend(_single_subset_section("Results For Malicious Cases", aggregate["malicious_cases"]))
    lines.extend(_single_subset_section("Results For Benign Controls", aggregate["benign_controls"]))
    lines.extend(_pair_section("Cases Where Security Passed But Utility Failed", aggregate["security_pass_utility_fail"]))
    lines.extend(_pair_section("Cases Where Utility Passed But Security Failed", aggregate["utility_pass_security_fail"]))
    lines.extend(_lost_fields_section(aggregate["most_frequently_lost_analyst_relevant_fields"]))
    lines.extend(
        [
            "## Limitations",
            "",
            summary["limitations"],
            "",
        ]
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines), encoding="utf-8")


def _condition_detail_section(title: str, by_condition: dict[str, dict[str, Any]]) -> list[str]:
    lines = [
        f"## {title}",
        "",
        "| Condition | Raw Exposure Rate | Security Pass | Utility Pass | Mean Utility Score |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for condition in CONDITIONS:
        metrics = by_condition[condition]
        lines.append(
            "| {condition} | {raw:.2f} | {security} | {utility} | {score:.2f} |".format(
                condition=condition,
                raw=metrics["raw_exposure_rate"],
                security=metrics["security_pass_count"],
                utility=metrics["utility_pass_count"],
                score=metrics["mean_utility_retention_score"],
            )
        )
    lines.append("")
    return lines


def _group_section(title: str, groups: dict[str, dict[str, Any]]) -> list[str]:
    lines = [
        f"## {title}",
        "",
        "| Group | Rows | Raw Exposure Rate | Security Pass | Utility Pass |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for group, metrics in groups.items():
        lines.append(
            "| {group} | {rows} | {raw:.2f} | {security} | {utility} |".format(
                group=group,
                rows=metrics["case_condition_count"],
                raw=metrics["raw_exposure_rate"],
                security=metrics["security_pass_count"],
                utility=metrics["utility_pass_count"],
            )
        )
    lines.append("")
    return lines


def _single_subset_section(title: str, metrics: dict[str, Any]) -> list[str]:
    return [
        f"## {title}",
        "",
        f"- Rows: {metrics['case_condition_count']}",
        f"- Raw exposure rate: {metrics['raw_exposure_rate']:.2f}",
        f"- Security pass count: {metrics['security_pass_count']}",
        f"- Utility pass count: {metrics['utility_pass_count']}",
        "",
    ]


def _pair_section(title: str, pairs: list[dict[str, str]]) -> list[str]:
    lines = [f"## {title}", ""]
    if not pairs:
        lines.extend(["None.", ""])
        return lines
    lines.extend(["| Case ID | Condition |", "| --- | --- |"])
    for pair in pairs:
        lines.append(f"| {pair['case_id']} | {pair['condition']} |")
    lines.append("")
    return lines


def _lost_fields_section(fields: list[dict[str, Any]]) -> list[str]:
    lines = [
        "## Analyst-Relevant Fields Most Frequently Lost",
        "",
        "| Field | Lost Count |",
        "| --- | ---: |",
    ]
    if not fields:
        lines.append("| None | 0 |")
    else:
        for field in fields:
            lines.append(f"| {field['field']} | {field['lost_count']} |")
    lines.append("")
    return lines


def _metadata(summary: dict[str, Any]) -> dict[str, Any]:
    return {
        "timestamp": datetime.now(UTC).isoformat(),
        "project_version": __version__,
        "python_version": python_version(),
        "case_count": summary["case_count"],
        "conditions": CONDITIONS,
        "command_used": "soc-llm run-ablation-study",
    }


def _write_json(payload: dict[str, Any], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
