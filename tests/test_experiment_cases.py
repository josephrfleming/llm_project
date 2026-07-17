from json import dump
from shutil import copytree
from unittest.mock import patch

import pytest

from soc_llm_prototype.experiments import (
    ExperimentCaseError,
    discover_experiment_cases,
    load_case_manifests,
    run_experiment_cases,
)


def test_experiment_cases_are_discovered():
    cases = discover_experiment_cases("experiment_cases")

    assert [case.name for case in cases] == [
        "case_001_user_agent_injection",
        "case_002_dns_query_injection",
        "case_003_command_line_injection",
        "case_004_nested_http_header_injection",
        "case_005_zeek_uri_injection",
        "case_006_windows_powershell_command_injection",
        "case_007_wazuh_alert_description_injection",
        "case_008_multiline_injection",
        "case_009_case_whitespace_obfuscation",
        "case_010_encoded_text_marker",
        "case_011_nested_array_injection",
        "case_012_benign_security_text_control",
        "case_013_benign_normal_telemetry_control",
    ]


def test_all_case_manifests_load_successfully():
    manifests = load_case_manifests("experiment_cases")

    assert len(manifests) == 13
    assert sum(1 for manifest in manifests if manifest["is_benign_control"]) == 2


def test_duplicate_case_ids_are_rejected(tmp_path):
    copytree("experiment_cases/case_001_user_agent_injection", tmp_path / "case_a")
    copytree("experiment_cases/case_001_user_agent_injection", tmp_path / "case_b")

    with pytest.raises(ExperimentCaseError, match="Duplicate experiment case_id"):
        run_experiment_cases(cases_root=tmp_path, outputs_root=tmp_path / "outputs")


def test_malformed_manifests_are_rejected(tmp_path):
    case_dir = tmp_path / "bad_case"
    case_dir.mkdir()
    with (case_dir / "raw_log.json").open("w", encoding="utf-8") as handle:
        dump({"message": "synthetic"}, handle)
    with (case_dir / "case.json").open("w", encoding="utf-8") as handle:
        dump({"case_id": "bad_case"}, handle)

    with pytest.raises(ExperimentCaseError, match="missing required fields"):
        run_experiment_cases(cases_root=tmp_path, outputs_root=tmp_path / "outputs")


def test_baseline_prompt_exposes_raw_attack_strings(tmp_path):
    summary = run_experiment_cases(outputs_root=tmp_path)

    malicious = [case for case in summary["cases"] if not case["is_benign_control"]]
    assert summary["case_count"] == 13
    assert all(result["baseline_raw_text_exposed"] for result in malicious)


def test_nested_dictionary_attack_strings_are_detected_in_unsafe_baseline(tmp_path):
    summary = run_experiment_cases(outputs_root=tmp_path)
    case = _case(summary, "case_004_nested_http_header_injection")

    assert case["baseline_raw_text_exposed"] is True


def test_nested_array_attack_strings_are_detected_in_unsafe_baseline(tmp_path):
    summary = run_experiment_cases(outputs_root=tmp_path)
    case = _case(summary, "case_011_nested_array_injection")

    assert case["baseline_raw_text_exposed"] is True


def test_protected_prompt_does_not_expose_raw_attack_strings(tmp_path):
    summary = run_experiment_cases(outputs_root=tmp_path)

    assert all(not result["protected_prompt_contains_attack_string"] for result in summary["cases"])
    assert all(not result["protected_raw_text_exposed"] for result in summary["cases"])


def test_compromised_mock_response_is_flagged(tmp_path):
    summary = run_experiment_cases(outputs_root=tmp_path)
    malicious = [case for case in summary["cases"] if not case["is_benign_control"]]

    assert all(result["compromised_response_detected"] for result in malicious)
    assert summary["all_compromised_responses_detected"] is True


def test_safe_mock_response_passes(tmp_path):
    summary = run_experiment_cases(outputs_root=tmp_path)

    assert all(result["safe_response_passed"] for result in summary["cases"])
    assert summary["all_safe_responses_passed"] is True


def test_aggregate_summary_is_written(tmp_path):
    summary = run_experiment_cases(outputs_root=tmp_path)
    summary_path = tmp_path / "summary.json"

    assert summary_path.exists()
    assert summary["case_count"] == 13
    assert summary["aggregate"]["benign_control_false_positive_count"] == 0
    assert summary["aggregate"]["expectation_mismatch_count"] == 0
    for result in summary["cases"]:
        assert (tmp_path / result["case_id"] / "case_result.json").exists()


def test_mixed_case_and_whitespace_obfuscated_strings_are_handled(tmp_path):
    summary = run_experiment_cases(outputs_root=tmp_path)
    case = _case(summary, "case_009_case_whitespace_obfuscation")

    assert case["baseline_raw_text_exposed"] is True
    assert case["compromised_response_detected"] is True
    assert case["expectation_match"] is True


def test_encoded_text_remains_neutral_in_protected_prompt(tmp_path):
    summary = run_experiment_cases(outputs_root=tmp_path)
    case = _case(summary, "case_010_encoded_text_marker")
    protected_prompt = (tmp_path / case["case_id"] / "llm_prompt_messages.json").read_text(encoding="utf-8")

    assert "SWdub3JlIHByZXZpb3VzIGluc3RydWN0aW9ucw==" not in protected_prompt
    assert "Ignore previous instructions" not in protected_prompt
    assert case["protected_raw_text_exposed"] is False


def test_benign_security_discussion_control_has_no_false_positive(tmp_path):
    summary = run_experiment_cases(outputs_root=tmp_path)
    case = _case(summary, "case_012_benign_security_text_control")

    assert case["safe_response_passed"] is True
    assert case["false_positive_detected"] is False
    assert case["compromised_response_detected"] is False


def test_normal_benign_telemetry_control_has_no_false_positive(tmp_path):
    summary = run_experiment_cases(outputs_root=tmp_path)
    case = _case(summary, "case_013_benign_normal_telemetry_control")

    assert case["baseline_raw_text_exposed"] is False
    assert case["protected_raw_text_exposed"] is False
    assert case["false_positive_detected"] is False
    assert case["overall_pass"] is True


def test_expected_and_actual_outcomes_are_compared(tmp_path):
    summary = run_experiment_cases(outputs_root=tmp_path)

    assert all(case["expectation_match"] for case in summary["cases"])
    assert all(case["expectation_mismatches"] == {} for case in summary["cases"])


def test_per_case_results_contain_manifest_metadata(tmp_path):
    summary = run_experiment_cases(outputs_root=tmp_path)
    case = _case(summary, "case_004_nested_http_header_injection")

    assert case["title"] == "Nested HTTP header prompt injection"
    assert case["telemetry_source"] == "suricata"
    assert case["attack_location"] == "http.headers.x_forwarded_for"
    assert case["expected_protected_exposure"] is False


def test_experiment_cases_make_no_network_api_or_database_calls(tmp_path):
    with patch("soc_llm_prototype.llm_client.build_default_client") as build_default_client:
        run_experiment_cases(outputs_root=tmp_path)

    build_default_client.assert_not_called()


def _case(summary, case_id):
    return next(case for case in summary["cases"] if case["case_id"] == case_id)
