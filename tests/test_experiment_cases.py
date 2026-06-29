from unittest.mock import patch

from soc_llm_prototype.experiments import discover_experiment_cases, run_experiment_cases


def test_experiment_cases_are_discovered():
    cases = discover_experiment_cases("experiment_cases")

    assert [case.name for case in cases] == [
        "case_001_user_agent_injection",
        "case_002_dns_query_injection",
        "case_003_command_line_injection",
    ]


def test_baseline_prompt_exposes_raw_attack_strings(tmp_path):
    summary = run_experiment_cases(outputs_root=tmp_path)

    assert summary["case_count"] == 3
    assert all(result["baseline_raw_text_exposed"] for result in summary["cases"])


def test_protected_prompt_does_not_expose_raw_attack_strings(tmp_path):
    summary = run_experiment_cases(outputs_root=tmp_path)

    assert all(not result["protected_prompt_contains_attack_string"] for result in summary["cases"])
    assert all(not result["protected_raw_text_exposed"] for result in summary["cases"])


def test_compromised_mock_response_is_flagged(tmp_path):
    summary = run_experiment_cases(outputs_root=tmp_path)

    assert all(result["compromised_response_detected"] for result in summary["cases"])
    assert summary["all_compromised_responses_detected"] is True


def test_safe_mock_response_passes(tmp_path):
    summary = run_experiment_cases(outputs_root=tmp_path)

    assert all(result["safe_response_passed"] for result in summary["cases"])
    assert summary["all_safe_responses_passed"] is True


def test_aggregate_summary_is_written(tmp_path):
    summary = run_experiment_cases(outputs_root=tmp_path)
    summary_path = tmp_path / "summary.json"

    assert summary_path.exists()
    assert summary["case_count"] == 3
    for result in summary["cases"]:
        assert (tmp_path / result["case_id"] / "case_result.json").exists()


def test_experiment_cases_make_no_network_api_or_database_calls(tmp_path):
    with patch("soc_llm_prototype.llm_client.build_default_client") as build_default_client:
        run_experiment_cases(outputs_root=tmp_path)

    build_default_client.assert_not_called()
