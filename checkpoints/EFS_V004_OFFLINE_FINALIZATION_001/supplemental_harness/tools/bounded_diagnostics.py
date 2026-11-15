"""Offline companion projection, NOT an edit to the frozen research candidate.

Retain original private evidence separately. Only fixed setting names and counts
are exposed; no request IDs, values, error text, headers or user paths are copied.
This is a bounded projection, not a general secret detector or publication grant.
"""
from __future__ import annotations
import re

SETTINGS = frozenset(("max_output_tokens", "store", "stream", "background",
    "parallel_tool_calls", "truncation", "tool_choice", "tools", "instructions",
    "reasoning.effort", "text.format"))

def project_mismatches(mappings: list, *, manifest_sha256: str, source_sha256: str) -> dict:
    """Project mappings from an independently reconstructed run, failing closed."""
    if type(mappings) is not list or len(mappings) > 48:
        raise ValueError("DIAGNOSTIC_MAPPING_BOUND")
    for pin in (manifest_sha256, source_sha256):
        if type(pin) is not str or re.fullmatch(r"[0-9a-f]{64}", pin) is None:
            raise ValueError("DIAGNOSTIC_PIN")
    rows = []
    for index, mapping in enumerate(mappings):
        if type(mapping) is not dict:
            raise ValueError("DIAGNOSTIC_MAPPING_TYPE")
        if mapping.get("kind") != "RETURNED_SETTINGS_MISMATCH":
            continue
        reason = mapping.get("reason")
        field = reason if type(reason) is str and reason in SETTINGS else "UNRECOGNIZED_PINNED_SETTING"
        rows.append({"classified_record_ordinal": index + 1,
                     "classification": "RETURNED_SETTINGS_MISMATCH", "setting": field})
    return {"schema": "efs-bounded-mismatch-diagnostic/1", "manifest_sha256": manifest_sha256,
            "source_inventory_sha256": source_sha256, "mismatch_count": len(rows), "rows": rows,
            "raw_values_headers_identifiers_exported": False,
            "scope": "ALLOWLISTED_FIELD_NAMES_ONLY_NOT_GENERAL_SECRET_DETECTION"}

def from_offline_run(directory, manifest_sha256: str) -> dict:
    """Read-only reconstruction through unchanged candidate APIs; no effects."""
    from launcher import engine, OFFLINE
    from launcher.storage import read_json, read_journal, digest
    from pathlib import Path
    root = Path(directory)
    summary = engine.inspect(root, manifest_sha256)
    if summary['provenance'] != OFFLINE:
        raise ValueError('OFFLINE_DIAGNOSTIC_ONLY')
    manifest = read_json(root/'MANIFEST.json')
    if digest(manifest) != manifest_sha256:
        raise ValueError('DIAGNOSTIC_MANIFEST_CHANGED_AFTER_INSPECTION')
    journal = read_journal(root/'JOURNAL.jsonl', manifest['run_id'])
    if journal['byte_sha256'] != summary['journal_sha256']:
        raise ValueError('DIAGNOSTIC_JOURNAL_CHANGED_AFTER_INSPECTION')
    rows = [event['data']['mapping'] for event in journal['events'] if event['kind'] == 'CLASSIFIED']
    return project_mismatches(rows, manifest_sha256=manifest_sha256,
                             source_sha256=summary['source_inventory_sha256'])
