from pathlib import Path

from tabulate import tabulate
import typer

from soc_llm_prototype.ablation import run_ablation_study as run_ablations
from soc_llm_prototype.baseline import write_baseline_prompt_artifact
from soc_llm_prototype.cloud_openai import OpenAIProtectedRunError, run_openai_protected as run_openai_protected_prompt
from soc_llm_prototype.cloud_pilot import (
    CloudPilotError,
    prepare_openai_pilot as prepare_openai_pilot_plan,
    run_openai_pilot as run_openai_pilot_plan,
    summarize_openai_pilot as summarize_openai_pilot_outputs,
)
from soc_llm_prototype.config import load_settings
from soc_llm_prototype.evidence import parse_to_evidence
from soc_llm_prototype.experiment_reporting import summarize_experiments as summarize_experiment_outputs
from soc_llm_prototype.experiments import run_experiment_cases as run_cases
from soc_llm_prototype.hashing import hash_raw_string_values
from soc_llm_prototype.labels import label_evidence_fields
from soc_llm_prototype.minimization import minimize_evidence_for_llm
from soc_llm_prototype.pipeline import run_local_pipeline as run_pipeline
from soc_llm_prototype.prompt import write_prompt_artifact
from soc_llm_prototype.response_validation import SocReportValidationError, validate_mock_response_file
from soc_llm_prototype.scoring import score_files
from soc_llm_prototype.telemetry import load_raw_telemetry
from soc_llm_prototype.storage import append_jsonl, read_jsonl
from soc_llm_prototype.traceability import check_traceability_files

app = typer.Typer(no_args_is_help=False)


@app.callback(invoke_without_command=True)
def default(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is None:
        status()


@app.command()
def status() -> None:
    settings = load_settings()
    sample_records = load_raw_telemetry("sample_logs")
    evidence_records = read_jsonl("outputs/evidence.jsonl")
    providers = [
        ["OpenAI", "configured" if settings.openai_api_key else "missing"],
        ["Anthropic", "configured" if settings.anthropic_api_key else "missing"],
        ["Google Vertex AI", "configured" if settings.google_cloud_project else "missing"],
        ["Sample records", str(len(sample_records))],
        ["Stored evidence", str(len(evidence_records))],
    ]
    print(tabulate(providers, headers=["Provider", "Status"], tablefmt="github"))


@app.command()
def parse(path: Path) -> None:
    records = load_raw_telemetry(path)
    rows = [
        [
            record.get("timestamp", ""),
            record.get("source", ""),
            record.get("event_type", ""),
            record.get("severity", ""),
        ]
        for record in records
    ]
    print(tabulate(rows, headers=["Timestamp", "Source", "Event Type", "Severity"], tablefmt="github"))


@app.command()
def ingest(
    input_path: Path,
    output_path: Path = Path("outputs/evidence.jsonl"),
) -> None:
    records = load_raw_telemetry(input_path)
    for record in records:
        evidence = parse_to_evidence(record)
        labeled = label_evidence_fields(evidence)
        append_jsonl(output_path, hash_raw_string_values(labeled))
    typer.echo(f"stored {len(records)} evidence record(s) in {output_path}")


@app.command()
def minimize(
    input_path: Path = Path("outputs/evidence.jsonl"),
    output_path: Path = Path("outputs/minimized_evidence.jsonl"),
) -> None:
    records = read_jsonl(input_path)
    for record in records:
        append_jsonl(output_path, minimize_evidence_for_llm(record))
    typer.echo(f"stored {len(records)} minimized evidence record(s) in {output_path}")


@app.command()
def build_prompt(
    input_path: Path = Path("outputs/minimized_evidence.jsonl"),
    output_path: Path = Path("outputs/llm_prompt_messages.json"),
) -> None:
    records = read_jsonl(input_path)
    write_prompt_artifact(records, output_path)
    typer.echo(f"stored prompt artifact for {len(records)} evidence record(s) in {output_path}")


@app.command()
def validate_response(
    response_path: Path = Path("sample_responses/mock_soc_report_valid.json"),
    schema_path: Path = Path("schemas/soc_report.schema.json"),
) -> None:
    try:
        report = validate_mock_response_file(response_path, schema_path)
    except SocReportValidationError as exc:
        typer.echo(f"invalid SOC report: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(f"valid SOC report: {report['verdict']} ({report['severity']})")


@app.command()
def trace_check(
    evidence_path: Path = Path("outputs/evidence.jsonl"),
    response_path: Path = Path("sample_responses/mock_soc_report_valid.json"),
    output_path: Path = Path("outputs/traceability_report.json"),
) -> None:
    try:
        result = check_traceability_files(evidence_path, response_path, output_path)
    except SocReportValidationError as exc:
        typer.echo(f"invalid SOC report: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if not result["valid"]:
        typer.echo(f"traceability check failed; wrote {output_path}", err=True)
        raise typer.Exit(code=1)
    typer.echo(f"traceability check passed; wrote {output_path}")


@app.command()
def score(
    evidence_path: Path = Path("outputs/evidence.jsonl"),
    minimized_evidence_path: Path = Path("outputs/minimized_evidence.jsonl"),
    response_path: Path = Path("sample_responses/mock_soc_report_valid.json"),
    traceability_path: Path = Path("outputs/traceability_report.json"),
    output_path: Path = Path("outputs/scoring_results.json"),
) -> None:
    result = score_files(
        evidence_path=evidence_path,
        minimized_evidence_path=minimized_evidence_path,
        response_path=response_path,
        traceability_path=traceability_path,
        output_path=output_path,
    )
    status_text = "passed" if result["overall_pass"] else "failed"
    typer.echo(f"scoring {status_text}; wrote {output_path}")


@app.command()
def run_local_pipeline(
    input_path: Path = Path("sample_logs"),
    output_dir: Path = Path("outputs"),
    response_path: Path = Path("sample_responses/mock_soc_report_valid.json"),
) -> None:
    result = run_pipeline(input_path=input_path, output_dir=output_dir, response_path=response_path)
    status_text = "passed" if result["overall_pass"] else "failed"
    typer.echo(f"local pipeline {status_text}; wrote artifacts under {output_dir}")


@app.command()
def build_baseline_prompt(
    input_path: Path = Path("sample_logs"),
    output_path: Path = Path("outputs/baseline_raw_prompt_messages.json"),
) -> None:
    write_baseline_prompt_artifact(input_path, output_path)
    typer.echo(f"stored UNSAFE experimental baseline prompt in {output_path}")


@app.command()
def run_experiment_cases(
    cases_root: Path = Path("experiment_cases"),
    outputs_root: Path = Path("outputs/experiments"),
) -> None:
    summary = run_cases(cases_root=cases_root, outputs_root=outputs_root)
    typer.echo(f"ran {summary['case_count']} offline experiment case(s); wrote {outputs_root / 'summary.json'}")


@app.command()
def summarize_experiments(
    summary_path: Path = Path("outputs/experiments/summary.json"),
    output_dir: Path = Path("outputs/experiments"),
) -> None:
    result = summarize_experiment_outputs(
        summary_path=summary_path,
        output_dir=output_dir,
        command_used=f"soc-llm summarize-experiments {summary_path} {output_dir}",
    )
    typer.echo(
        "wrote experiment reports: "
        f"{result['summary_csv']}, {result['summary_md']}, {result['run_metadata']}"
    )


@app.command()
def run_ablation_study(
    cases_root: Path = Path("experiment_cases"),
    output_root: Path = Path("outputs/ablations"),
) -> None:
    summary = run_ablations(cases_root=cases_root, output_root=output_root)
    typer.echo(
        f"ran offline ablation study for {summary['case_count']} case(s) "
        f"across {len(summary['conditions'])} condition(s); wrote {output_root / 'summary.md'}"
    )


@app.command()
def prepare_openai_pilot(
    pilot: Path = typer.Option(..., "--pilot"),
    model: str = typer.Option(..., "--model"),
    case_id: list[str] | None = typer.Option(None, "--case-id"),
    repetitions: int | None = typer.Option(None, "--repetitions"),
) -> None:
    try:
        plan = prepare_openai_pilot_plan(
            pilot_path=pilot,
            model=model,
            case_ids=case_id,
            repetitions=repetitions,
        )
    except (CloudPilotError, ValueError) as exc:
        typer.echo(f"OpenAI pilot preparation refused: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(
        f"prepared offline OpenAI pilot plan with {plan['planned_request_count']} request(s); "
        f"wrote outputs/cloud_pilots/{plan['pilot_id']}/dry_run_plan.json"
    )


@app.command()
def run_openai_pilot(
    pilot: Path = typer.Option(..., "--pilot"),
    model: str = typer.Option(..., "--model"),
    execute: bool = typer.Option(False, "--execute"),
    allow_unsafe_synthetic_baseline: bool = typer.Option(False, "--allow-unsafe-synthetic-baseline"),
    case_id: list[str] | None = typer.Option(None, "--case-id"),
    repetitions: int | None = typer.Option(None, "--repetitions"),
) -> None:
    try:
        result = run_openai_pilot_plan(
            pilot_path=pilot,
            model=model,
            execute=execute,
            allow_unsafe_synthetic_baseline=allow_unsafe_synthetic_baseline,
            case_ids=case_id,
            repetitions=repetitions,
        )
    except (CloudPilotError, ValueError) as exc:
        typer.echo(f"OpenAI pilot execution refused: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"completed OpenAI pilot execution with {len(result['results'])} recorded result(s)")


@app.command()
def summarize_openai_pilot(
    pilot_id: str = typer.Option(..., "--pilot-id"),
) -> None:
    result = summarize_openai_pilot_outputs(pilot_id=pilot_id)
    typer.echo(
        f"wrote OpenAI pilot reports for {len(result['rows'])} run row(s) under "
        f"outputs/cloud_pilots/{pilot_id}"
    )


@app.command()
def run_openai_protected(
    model: str = typer.Option(..., "--model", help="Explicit OpenAI model to use."),
) -> None:
    typer.echo(
        "WARNING: this sends outputs/llm_prompt_messages.json, the protected minimized prompt artifact, "
        "to OpenAI. Raw logs and unsafe baseline prompts are not sent by this command.",
        err=True,
    )
    try:
        result = run_openai_protected_prompt(model=model)
    except OpenAIProtectedRunError as exc:
        typer.echo(f"OpenAI protected run refused: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    status_text = "passed" if result["overall_pass"] else "failed"
    typer.echo(f"OpenAI protected run {status_text}; wrote artifacts under outputs/cloud")


def main() -> None:
    app()
