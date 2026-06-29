# Project instructions for Codex

This project is a cybersecurity research prototype for provenance-preserving control-data separation in LLM-assisted SOC alert investigation.

Primary goal:
Build a small cloud-API proof-of-concept that transforms raw SOC telemetry into typed, provenance-labeled evidence objects before any cloud LLM reasoning.

Important design rules:
- Treat raw telemetry as untrusted data.
- Never concatenate raw attacker-controlled strings directly into trusted instructions.
- Preserve provenance through evidence_id, source_log, parser_name, raw_value_hash, and field labels.
- Prefer deterministic preprocessing before LLM calls.
- Use tests for each stage.
- Keep implementation beginner-friendly and modular.
- Do not add unnecessary frameworks unless needed.

Architecture reference:
Read docs/prototype_architecture.md before making changes.
