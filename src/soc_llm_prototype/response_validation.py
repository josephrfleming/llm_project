from json import load
from pathlib import Path
from typing import Any


class SocReportValidationError(ValueError):
    pass


def load_mock_response(path: str | Path) -> dict[str, Any]:
    with Path(path).open(encoding="utf-8") as handle:
        payload = load(handle)
    if not isinstance(payload, dict):
        raise SocReportValidationError("SOC report response must be a JSON object")
    return payload


def load_soc_report_schema(path: str | Path = "schemas/soc_report.schema.json") -> dict[str, Any]:
    with Path(path).open(encoding="utf-8") as handle:
        schema = load(handle)
    if not isinstance(schema, dict):
        raise SocReportValidationError("SOC report schema must be a JSON object")
    return schema


def validate_soc_report(
    report: dict[str, Any],
    schema_path: str | Path = "schemas/soc_report.schema.json",
) -> None:
    schema = load_soc_report_schema(schema_path)
    try:
        from jsonschema import ValidationError, validate
    except ModuleNotFoundError:
        _validate_soc_report_fallback(report)
        return

    try:
        validate(instance=report, schema=schema)
    except ValidationError as exc:
        raise SocReportValidationError(exc.message) from exc


def validate_mock_response_file(
    response_path: str | Path,
    schema_path: str | Path = "schemas/soc_report.schema.json",
) -> dict[str, Any]:
    report = load_mock_response(response_path)
    validate_soc_report(report, schema_path)
    return report


def _validate_soc_report_fallback(report: dict[str, Any]) -> None:
    required = {"verdict", "severity", "summary", "evidence_refs", "claims", "recommended_actions"}
    missing = sorted(required - set(report))
    if missing:
        raise SocReportValidationError(f"Missing required SOC report fields: {', '.join(missing)}")

    _require_string(report["verdict"], "verdict")
    _require_severity(report["severity"])
    _require_string(report["summary"], "summary")
    _require_string_list(report["evidence_refs"], "evidence_refs", min_items=1)
    _require_string_list(report["recommended_actions"], "recommended_actions", min_items=0)

    claims = report["claims"]
    if not isinstance(claims, list) or not claims:
        raise SocReportValidationError("claims must be a non-empty array")

    for index, claim in enumerate(claims):
        _validate_claim(claim, index)


def _validate_claim(claim: Any, index: int) -> None:
    if not isinstance(claim, dict):
        raise SocReportValidationError(f"claims[{index}] must be an object")

    required = {"claim_text", "evidence_refs", "confidence"}
    missing = sorted(required - set(claim))
    if missing:
        raise SocReportValidationError(f"claims[{index}] missing required fields: {', '.join(missing)}")

    _require_string(claim["claim_text"], f"claims[{index}].claim_text")
    _require_string_list(claim["evidence_refs"], f"claims[{index}].evidence_refs", min_items=1)
    confidence = claim["confidence"]
    if not isinstance(confidence, int | float) or not 0 <= confidence <= 1:
        raise SocReportValidationError(f"claims[{index}].confidence must be a number between 0 and 1")


def _require_string(value: Any, name: str) -> None:
    if not isinstance(value, str) or not value:
        raise SocReportValidationError(f"{name} must be a non-empty string")


def _require_severity(value: Any) -> None:
    allowed = {"low", "medium", "high", "critical"}
    if value not in allowed:
        raise SocReportValidationError("severity must be one of: critical, high, low, medium")


def _require_string_list(value: Any, name: str, min_items: int) -> None:
    if not isinstance(value, list) or len(value) < min_items:
        raise SocReportValidationError(f"{name} must be an array with at least {min_items} item(s)")
    for index, item in enumerate(value):
        if not isinstance(item, str) or not item:
            raise SocReportValidationError(f"{name}[{index}] must be a non-empty string")
