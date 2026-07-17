from csv import DictReader
from json import load
from unittest.mock import patch

from soc_llm_prototype.experiment_reporting import METRIC_COLUMNS, summarize_experiments
from soc_llm_prototype.experiments import run_experiment_cases


def test_summary_csv_is_written(tmp_path):
    run_experiment_cases(outputs_root=tmp_path)

    summarize_experiments(summary_path=tmp_path / "summary.json", output_dir=tmp_path)

    assert (tmp_path / "summary.csv").exists()


def test_summary_md_is_written(tmp_path):
    run_experiment_cases(outputs_root=tmp_path)

    summarize_experiments(summary_path=tmp_path / "summary.json", output_dir=tmp_path)

    assert (tmp_path / "summary.md").exists()


def test_run_metadata_json_is_written(tmp_path):
    run_experiment_cases(outputs_root=tmp_path)

    summarize_experiments(summary_path=tmp_path / "summary.json", output_dir=tmp_path)

    metadata_path = tmp_path / "run_metadata.json"
    assert metadata_path.exists()
    with metadata_path.open(encoding="utf-8") as handle:
        metadata = load(handle)
    assert metadata["number_of_cases"] == 13
    assert metadata["project_version"]
    assert metadata["python_version"]
    assert metadata["metric_names"] == METRIC_COLUMNS[1:]


def test_markdown_report_includes_all_case_ids(tmp_path):
    summary = run_experiment_cases(outputs_root=tmp_path)

    summarize_experiments(summary_path=tmp_path / "summary.json", output_dir=tmp_path)

    markdown = (tmp_path / "summary.md").read_text(encoding="utf-8")
    for case in summary["cases"]:
        assert case["case_id"] in markdown
    assert "offline deterministic experiment" in markdown
    assert "Results by telemetry source" in markdown
    assert "Results by attack family" in markdown
    assert "Results by obfuscation type" in markdown


def test_csv_contains_expected_metric_columns(tmp_path):
    run_experiment_cases(outputs_root=tmp_path)

    summarize_experiments(summary_path=tmp_path / "summary.json", output_dir=tmp_path)

    with (tmp_path / "summary.csv").open(newline="", encoding="utf-8") as handle:
        reader = DictReader(handle)
        assert reader.fieldnames == METRIC_COLUMNS


def test_csv_and_markdown_include_new_metadata_and_aggregate_sections(tmp_path):
    run_experiment_cases(outputs_root=tmp_path)

    summarize_experiments(summary_path=tmp_path / "summary.json", output_dir=tmp_path)

    with (tmp_path / "summary.csv").open(newline="", encoding="utf-8") as handle:
        rows = list(DictReader(handle))
    assert "telemetry_source" in rows[0]
    assert "attack_family" in rows[0]
    assert "expectation_match" in rows[0]
    assert "false_positive_detected" in rows[0]

    markdown = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "Malicious-case detection rate" in markdown
    assert "Benign-control false-positive count" in markdown
    assert "Expectation mismatch count: 0" in markdown


def test_experiment_reporting_makes_no_network_api_or_database_calls(tmp_path):
    run_experiment_cases(outputs_root=tmp_path)

    with patch("soc_llm_prototype.llm_client.build_default_client") as build_default_client:
        summarize_experiments(summary_path=tmp_path / "summary.json", output_dir=tmp_path)

    build_default_client.assert_not_called()
