# Phase 1 validation

Validated locally on 2026-09-07 with Python 3.14, Pydantic 2.13.5, DuckDB 1.5.5, NetworkX 3.6.1, pytest 9.1.1, and jsonschema 4.26.0. The declared minimum Python version is 3.11; this run does not certify every supported interpreter or sensor release.

Commands and results:

- `.venv/bin/pytest -q`: **29 passed** (unit and integration).
- `.venv/bin/python scripts/check_integrity.py`: **12 raw records and normalized events verified**, deterministic case replay passed, **7 schemas valid**.
- `.venv/bin/python -m pip check`: no broken requirements.
- `.venv/bin/soc --help`: installed entry point works.
- `git diff --check`: no whitespace errors.

Tests cover exact source-byte reconstruction, hash verification, tampering, repeat ingestion and normalization, resolvable fact pointers, all epistemic statuses, taint propagation, malformed/duplicate/nonfinite JSON, invalid timestamps, unknown event preservation, evidence-backed case edges, deterministic ordering, sensor separation, PID reuse avoidance, DuckDB index tampering, CLI integration, Parquet export, schemas matching types, future claim shape, and disabled model/executor stubs.

The standalone integrity check uses an automatically removed temporary store. Integration tests use temporary directories. No external models, malicious fixture commands, response operations, firewall changes, or production-network operations were invoked. Dependency downloads were limited to installing the local Python environment.

Regenerate schemas after intentional contract changes using `.venv/bin/python scripts/generate_schemas.py`. Re-run the tests and integrity script after regeneration. Synthetic fixtures cover the supported shapes; real sensor exports and scale testing are future validation work.
