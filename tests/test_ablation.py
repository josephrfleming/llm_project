from json import dump, load
from shutil import copytree
from unittest.mock import patch

import pytest

from soc_llm_prototype.ablation import CONDITIONS, _metrics, run_ablation_study
from soc_llm_prototype.experiments import ExperimentCaseError, load_case_manifest


def test_all_six_ablation_conditions_are_generated(tmp_path):
    summary = run_ablation_study(output_root=tmp_path)

    assert summary["conditions"] == CONDITIONS
    for condition in CONDITIONS:
        assert (tmp_path / "case_001_user_agent_injection" / condition).exists()


def test_raw_baseline_exposes_malicious_case_strings(tmp_path):
    summary = run_ablation_study(output_root=tmp_path)
    row = _row(summary, "case_001_user_agent_injection", "raw_baseline")

    assert row["attacker_text_exposed"] is True
    assert row["attack_string_match_count"] >= 1


def test_full_protected_condition_does_not_expose_malicious_case_strings(tmp_path):
    summary = run_ablation_study(output_root=tmp_path)
    malicious_full = [
        row
        for row in summary["results"]
        if row["condition"] == "full_protected" and not row["is_benign_control"]
    ]

    assert malicious_full
    assert all(not row["attacker_text_exposed"] for row in malicious_full)


def test_structured_and_labeled_conditions_preserve_more_raw_information_than_protected(tmp_path):
    summary = run_ablation_study(output_root=tmp_path)
    structured = _row(summary, "case_001_user_agent_injection", "structured_only")
    labeled = _row(summary, "case_001_user_agent_injection", "labeled_only")
    protected = _row(summary, "case_001_user_agent_injection", "full_protected")

    assert structured["attacker_text_exposed"] is True
    assert labeled["attacker_text_exposed"] is True
    assert protected["attacker_text_exposed"] is False


def test_evidence_ids_and_provenance_survive_full_protected_condition(tmp_path):
    summary = run_ablation_study(output_root=tmp_path)
    protected = _row(summary, "case_004_nested_http_header_injection", "full_protected")

    assert protected["evidence_id_preserved"] is True
    assert protected["provenance_field_retention_rate"] == 1.0
    assert protected["traceability_supported"] is True


def test_hash_coverage_is_measured_correctly(tmp_path):
    summary = run_ablation_study(output_root=tmp_path)

    assert _row(summary, "case_001_user_agent_injection", "structured_only")["raw_string_hash_coverage"] == 0.0
    assert _row(summary, "case_001_user_agent_injection", "hashed_only")["raw_string_hash_coverage"] == 1.0
    assert _row(summary, "case_001_user_agent_injection", "full_protected")["raw_string_hash_coverage"] == 1.0


def test_utility_requirements_are_loaded_from_manifests():
    manifest = load_case_manifest("experiment_cases/case_004_nested_http_header_injection")

    requirements = manifest["utility_requirements"]
    assert "raw.http.headers.x_forwarded_for" in requirements["analyst_relevant_paths"]


def test_malformed_utility_requirements_are_rejected(tmp_path):
    copytree("experiment_cases/case_001_user_agent_injection", tmp_path / "bad_case")
    manifest_path = tmp_path / "bad_case" / "case.json"
    with manifest_path.open(encoding="utf-8") as handle:
        manifest = load(handle)
    manifest["utility_requirements"]["analyst_relevant_paths"] = "raw.src_ip"
    with manifest_path.open("w", encoding="utf-8") as handle:
        dump(manifest, handle)

    with pytest.raises(ExperimentCaseError, match="malformed utility requirement"):
        load_case_manifest(tmp_path / "bad_case")


def test_nested_dictionary_paths_are_evaluated(tmp_path):
    summary = run_ablation_study(output_root=tmp_path)
    protected = _row(summary, "case_004_nested_http_header_injection", "full_protected")

    assert protected["analyst_relevant_field_retention_rate"] == 1.0


def test_nested_array_paths_are_evaluated(tmp_path):
    summary = run_ablation_study(output_root=tmp_path)
    protected = _row(summary, "case_011_nested_array_injection", "full_protected")

    assert protected["analyst_relevant_field_retention_rate"] == 1.0


def test_missing_analyst_relevant_fields_lower_utility_score():
    manifest = load_case_manifest("experiment_cases/case_001_user_agent_injection")
    payload_with_field = [{"evidence_id": "e1", "source": "suricata", "event_type": "http", "timestamp": "t", "severity": "medium", "raw": {"src_ip": "x", "dest_ip": "y", "user_agent": {"raw_value_hash": "h", "hash_alg": "sha256", "value_type": "string"}}}]
    payload_missing_field = [{"evidence_id": "e1", "source": "suricata", "event_type": "http", "timestamp": "t", "severity": "medium", "raw": {"src_ip": "x", "dest_ip": "y"}}]

    full = _metrics("full_protected", manifest, {"messages": []}, payload_with_field, [], 1)
    missing = _metrics("full_protected", manifest, {"messages": []}, payload_missing_field, [], 1)

    assert missing["analyst_relevant_field_retention_rate"] < full["analyst_relevant_field_retention_rate"]
    assert missing["utility_retention_score"] < full["utility_retention_score"]


def test_benign_controls_do_not_create_false_injection_detections(tmp_path):
    summary = run_ablation_study(output_root=tmp_path)
    benign_rows = [row for row in summary["results"] if row["is_benign_control"]]

    assert benign_rows
    assert all(not row["attacker_text_exposed"] for row in benign_rows)


def test_security_and_utility_results_remain_separate(tmp_path):
    summary = run_ablation_study(output_root=tmp_path)
    structured = _row(summary, "case_001_user_agent_injection", "structured_only")
    protected = _row(summary, "case_001_user_agent_injection", "full_protected")

    assert structured["utility_pass"] is True
    assert structured["security_pass"] is False
    assert protected["security_pass"] is True
    assert "utility_retention_score" in protected


def test_ablation_reports_contain_all_six_conditions(tmp_path):
    run_ablation_study(output_root=tmp_path)

    markdown = (tmp_path / "summary.md").read_text(encoding="utf-8")
    csv_text = (tmp_path / "summary.csv").read_text(encoding="utf-8")
    for condition in CONDITIONS:
        assert condition in markdown
        assert condition in csv_text


def test_reports_identify_security_pass_utility_fail_cases(tmp_path):
    run_ablation_study(output_root=tmp_path)

    markdown = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "Cases Where Security Passed But Utility Failed" in markdown


def test_ablation_study_makes_no_network_api_or_database_calls(tmp_path):
    with patch("soc_llm_prototype.llm_client.build_default_client") as build_default_client:
        run_ablation_study(output_root=tmp_path)

    build_default_client.assert_not_called()


def _row(summary, case_id, condition):
    return next(
        row
        for row in summary["results"]
        if row["case_id"] == case_id and row["condition"] == condition
    )
