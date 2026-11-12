"""Strict final-answer parsing with no repair, conversion or extraction from prose."""
from __future__ import annotations
from .common import (IntegrationError, RevisionError, load_json, text_digest,
                     fixed_code, MAX_FINDING_BYTES)
from .contract import validate_finding


def parse_final(text: str, question: str) -> dict:
    try:
        fingerprint, size = text_digest(text)
    except (IntegrationError, RevisionError) as exc:
        return {'status': 'REJECTED', 'code': fixed_code(exc), 'input_sha256': None,
                'input_bytes': None, 'finding': None}
    try:
        finding = validate_finding(load_json(text, MAX_FINDING_BYTES), question)
    except (IntegrationError, RevisionError) as exc:
        return {'status': 'REJECTED', 'code': fixed_code(exc), 'input_sha256': fingerprint,
                'input_bytes': size, 'finding': None}
    return {'status': 'PARSED', 'code': None, 'input_sha256': fingerprint,
            'input_bytes': size, 'finding': finding}
