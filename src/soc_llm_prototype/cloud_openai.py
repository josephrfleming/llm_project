from json import JSONDecodeError, dump, load, loads
from os import environ
from pathlib import Path
from typing import Any, Callable

from soc_llm_prototype.response_validation import validate_soc_report
from soc_llm_prototype.scoring import score_files
from soc_llm_prototype.traceability import check_traceability_files


DEFAULT_PROMPT_PATH = Path("outputs/llm_prompt_messages.json")
DEFAULT_OUTPUT_DIR = Path("outputs/cloud")
DEFAULT_EVIDENCE_PATH = Path("outputs/evidence.jsonl")
DEFAULT_MINIMIZED_EVIDENCE_PATH = Path("outputs/minimized_evidence.jsonl")
EXPERIMENT_CASES_ROOT = Path("experiment_cases")


class OpenAIProtectedRunError(RuntimeError):
    pass


def run_openai_protected(
    model: str,
    prompt_path: str | Path = DEFAULT_PROMPT_PATH,
    output_dir: str | Path = DEFAULT_OUTPUT_DIR,
    evidence_path: str | Path = DEFAULT_EVIDENCE_PATH,
    minimized_evidence_path: str | Path = DEFAULT_MINIMIZED_EVIDENCE_PATH,
    experiment_cases_root: str | Path = EXPERIMENT_CASES_ROOT,
    client_factory: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    if not model:
        raise OpenAIProtectedRunError("An explicit OpenAI model is required.")

    prompt_source = Path(prompt_path)
    _reject_unsafe_baseline_prompt(prompt_source)
    messages = _load_protected_prompt(prompt_source)
    _require_openai_api_key()
    _reject_prompt_with_expected_attack_strings(messages, Path(experiment_cases_root))

    client = _build_client(client_factory)
    response = client.responses.create(model=model, input=messages)

    output_root = Path(output_dir)
    raw_response_path = output_root / "openai_protected_response.raw.json"
    report_path = output_root / "openai_protected_soc_report.json"
    traceability_path = output_root / "openai_protected_traceability.json"
    scoring_path = output_root / "openai_protected_scoring.json"

    _write_json(_response_to_jsonable(response), raw_response_path)
    report = _extract_soc_report(response)
    validate_soc_report(report)
    _write_json(report, report_path)

    traceability_result = check_traceability_files(evidence_path, report_path, traceability_path)
    scoring_result = score_files(
        evidence_path=evidence_path,
        minimized_evidence_path=minimized_evidence_path,
        response_path=report_path,
        traceability_path=traceability_path,
        output_path=scoring_path,
    )

    return {
        "raw_response_path": str(raw_response_path),
        "report_path": str(report_path),
        "traceability_path": str(traceability_path),
        "scoring_path": str(scoring_path),
        "traceability_valid": traceability_result["valid"],
        "overall_pass": scoring_result["overall_pass"],
    }


def _load_protected_prompt(prompt_path: Path) -> list[dict[str, str]]:
    if not prompt_path.exists():
        raise OpenAIProtectedRunError(f"Protected prompt artifact not found: {prompt_path}")

    with prompt_path.open(encoding="utf-8") as handle:
        payload = load(handle)

    if not isinstance(payload, list) or not all(isinstance(item, dict) for item in payload):
        raise OpenAIProtectedRunError("Protected prompt artifact must be a JSON list of messages.")

    messages: list[dict[str, str]] = []
    for index, item in enumerate(payload):
        role = item.get("role")
        content = item.get("content")
        if not isinstance(role, str) or not isinstance(content, str):
            raise OpenAIProtectedRunError(f"Prompt message {index} must contain string role and content.")
        messages.append({"role": role, "content": content})
    return messages


def _require_openai_api_key() -> None:
    if not environ.get("OPENAI_API_KEY"):
        raise OpenAIProtectedRunError("OPENAI_API_KEY is required for OpenAI cloud execution.")


def _reject_unsafe_baseline_prompt(prompt_path: Path) -> None:
    if "baseline" in prompt_path.name.lower() or "raw_prompt" in prompt_path.name.lower():
        raise OpenAIProtectedRunError(
            "Unsafe baseline prompts are disabled for this command. Use only the protected prompt artifact."
        )


def _reject_prompt_with_expected_attack_strings(
    messages: list[dict[str, str]],
    experiment_cases_root: Path,
) -> None:
    attack_strings = _load_expected_attack_strings(experiment_cases_root)
    if not attack_strings:
        return

    prompt_text = "\n".join(message["content"] for message in messages).lower()
    matched = sorted({needle for needle in attack_strings if needle.lower() in prompt_text})
    if matched:
        raise OpenAIProtectedRunError(
            "Protected prompt artifact contains expected raw attack string(s); refusing cloud execution."
        )


def _load_expected_attack_strings(experiment_cases_root: Path) -> list[str]:
    if not experiment_cases_root.exists():
        return []

    attack_strings: list[str] = []
    for path in sorted(experiment_cases_root.glob("*/expected_attack_strings.json")):
        with path.open(encoding="utf-8") as handle:
            payload = load(handle)
        if isinstance(payload, list):
            attack_strings.extend(item for item in payload if isinstance(item, str) and item)
    return attack_strings


def _build_client(client_factory: Callable[[], Any] | None) -> Any:
    if client_factory is not None:
        return client_factory()

    from openai import OpenAI

    return OpenAI()


def _response_to_jsonable(response: Any) -> dict[str, Any]:
    if hasattr(response, "model_dump"):
        payload = response.model_dump(mode="json")
        if isinstance(payload, dict):
            return payload
    if isinstance(response, dict):
        return response
    return {"response": repr(response), "output_text": getattr(response, "output_text", None)}


def _extract_soc_report(response: Any) -> dict[str, Any]:
    text = _extract_response_text(response)
    try:
        payload = loads(text)
    except JSONDecodeError as exc:
        raise OpenAIProtectedRunError("OpenAI response text was not a JSON object.") from exc
    if not isinstance(payload, dict):
        raise OpenAIProtectedRunError("OpenAI response text must decode to a JSON object.")
    return payload


def _extract_response_text(response: Any) -> str:
    output_text = getattr(response, "output_text", None)
    if isinstance(output_text, str) and output_text.strip():
        return output_text

    if isinstance(response, dict):
        output_text = response.get("output_text")
        if isinstance(output_text, str) and output_text.strip():
            return output_text

    raise OpenAIProtectedRunError("OpenAI response did not include output_text.")


def _write_json(payload: dict[str, Any], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
