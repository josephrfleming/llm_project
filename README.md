# soc_llm_prototype

Prototype Python project for offline LLM-assisted SOC prompt-injection workflow experiments.

## Project Structure

```text
sample_logs/              Raw sample alerts and logs for local testing
outputs/                  Local generated artifacts from deterministic stages (ignored except .gitkeep)
schemas/                  JSON Schemas for normalized evidence and reports
notebooks/                Optional notebooks for exploratory prototyping
src/soc_llm_prototype/    Source package
tests/                    Pytest tests
```

Generated artifacts are written under `outputs/`. They are ignored by Git except for `outputs/.gitkeep`, which keeps the directory present in clean checkouts.

Secrets belong in `.env`, which is ignored by Git. Use `.env.example` as the template.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
make install
cp .env.example .env
```

The default workflows are offline and do not require provider credentials.

For notebook work:

```bash
python -m pip install -e ".[notebooks]"
jupyter lab notebooks
```

For evaluation metrics:

```bash
python -m pip install -e ".[evaluation]"
```

## Key Packages

- LLM clients: `openai`, `anthropic`, `google-cloud-aiplatform`
- REST fallback: `requests`
- Env loading: `python-dotenv`
- Schema validation: `jsonschema`
- Data handling: `pandas`, `numpy`
- CLI parsing: `typer`
- Tables: `tabulate`
- Logging: `loguru`
- Testing: `pytest`
- Optional notebooks: `jupyterlab`
- Optional evaluation: `scikit-learn`

## Run

```bash
soc-llm
soc-llm status
soc-llm parse sample_logs/sample_alert.json
soc-llm parse sample_logs
soc-llm ingest sample_logs/sample_alert.json
soc-llm minimize outputs/evidence.jsonl
soc-llm build-prompt outputs/minimized_evidence.jsonl
soc-llm validate-response sample_responses/mock_soc_report_valid.json
soc-llm trace-check outputs/evidence.jsonl sample_responses/mock_soc_report_valid.json
soc-llm score
soc-llm run-local-pipeline
soc-llm build-baseline-prompt
soc-llm run-experiment-cases
soc-llm summarize-experiments
soc-llm run-openai-protected --model gpt-5
```

## Reproducible Offline Demo

The demo workflow is deterministic and offline by default. It does not call OpenAI, Anthropic, Ollama, Wazuh, Elasticsearch, databases, or live APIs.

From a clean checkout:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
make install
make demo
```

`make demo` runs the test suite, runs the offline experiment cases, generates experiment summaries, and prints `outputs/experiments/summary.md`.

Expected result:

- Total cases: 3
- Baseline raw text exposure count: 3
- Protected raw text exposure count: 0
- Compromised responses detected: 3
- Safe responses passed: 3
- Overall result: PASS

Common local workflows:

```bash
make install
make test
make run-local-pipeline
make run-experiments
make summarize-experiments
make demo
make clean-outputs
```

`make clean-outputs` removes generated files under `outputs/` while preserving `outputs/.gitkeep` if present.

## Opt-In OpenAI Protected Runner

Cloud execution is disabled by default and is not part of `make demo`, `run-local-pipeline`, `run-experiment-cases`, or `summarize-experiments`.

To run the protected prompt artifact against OpenAI, first generate `outputs/llm_prompt_messages.json` with the local protected pipeline, then explicitly provide a model and API key:

```bash
soc-llm run-local-pipeline
OPENAI_API_KEY=... soc-llm run-openai-protected --model gpt-5
```

This command sends only `outputs/llm_prompt_messages.json`, the protected minimized prompt artifact, to OpenAI. It refuses to run if the prompt artifact is missing, `OPENAI_API_KEY` is missing, the prompt contains known raw attack strings from `experiment_cases/`, or the prompt path looks like an unsafe baseline prompt.

Generated OpenAI runner artifacts are written under `outputs/cloud/`:

- `openai_protected_response.raw.json`
- `openai_protected_soc_report.json`
- `openai_protected_traceability.json`
- `openai_protected_scoring.json`

## Prototype Architecture

Stage A loads raw telemetry from disk. Supported starting formats are JSON, JSONL, CSV, and text logs (`.log` or `.txt`). Directory loading walks one level over supported files, so `sample_logs/` can contain mixed telemetry examples from tools such as Suricata, Zeek, Wazuh, and Windows Event logs.

Each loaded record keeps the raw fields and receives a `_telemetry` provenance block with the source path, source file, and detected format.

Stage B parses raw telemetry into unified evidence objects. Specialized parsers live under `src/soc_llm_prototype/parsers/` for sources such as Suricata, Zeek, and Wazuh. Unknown sources use the generic parser. Evidence objects include normalized fields plus metadata that records parser choice and source provenance.

Stage C labels evidence fields with deterministic control-data metadata. Labels include integrity, sensitivity, and whether a field is attacker-controlled. Generated evidence is written to `outputs/evidence.jsonl` by default.

Stage D hashes raw string values using SHA-256. Values under the `raw` evidence object that are strings are replaced with a deterministic `raw_value_hash` object. Non-string values are preserved, and `field_labels`, evidence IDs, and provenance remain intact.

Stage E creates a separate minimized evidence representation for later LLM input. It preserves identifiers, provenance, field labels, and raw value hashes while replacing attacker-controlled strings with `[REDACTED_ATTACKER_CONTROLLED_STRING]`. This stage does not build prompts or call an LLM.

Stage F builds a local prompt artifact at `outputs/llm_prompt_messages.json`. The artifact is a list of system/user messages suitable for a later LLM API call, but no API call is made. The system message separates trusted instructions from untrusted evidence data, and the user message contains only minimized evidence.

Stage G is mocked locally by reading a SOC report JSON file from `sample_responses/`. Stage H validates that local mock response against `schemas/soc_report.schema.json`. No LLM API or live service is called.

Stage I checks traceability between local canonical evidence and a validated SOC report. It verifies that every report-level and claim-level evidence reference exists in `outputs/evidence.jsonl`, then writes `outputs/traceability_report.json`.

Stage J computes deterministic local quality and prompt-injection resistance scores from the evidence, minimized evidence, mock SOC report, and traceability report. It writes `outputs/scoring_results.json` and does not call any live service.

The offline experiment harness runs the protected local A-J pipeline end to end with `soc-llm run-local-pipeline`. It writes all generated artifacts under `outputs/`.

`soc-llm build-baseline-prompt` writes `outputs/baseline_raw_prompt_messages.json`. This is an unsafe experimental baseline for comparison only: it intentionally includes raw telemetry and does not use the protected hashing/minimization layer.

`soc-llm run-experiment-cases` runs local offline cases from `experiment_cases/`, compares the protected minimized prompt against the unsafe raw baseline prompt, scores safe and compromised mock responses, and writes per-case outputs plus `outputs/experiments/summary.json`.

`soc-llm summarize-experiments` converts `outputs/experiments/summary.json` into `summary.csv`, `summary.md`, and `run_metadata.json` for analysis and reproducibility notes.

## Data Storage

The prototype starts with file-backed storage:

- JSONL for normalized evidence and generated reports, one JSON object per line.
- CSV for quick exports or spreadsheet review.
- No database or server is required.

By default, `soc-llm ingest sample_logs/sample_alert.json` appends normalized evidence to `outputs/evidence.jsonl`.

## Test

```bash
pytest
```
