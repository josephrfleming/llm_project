"""Bounded, deterministic JSON handling; payload-free error codes."""
from __future__ import annotations
import math
import re
from efs_answer_v2.common import (RevisionError, canonical, clone, digest, sha,
                                strict_json, checked_path, read_bytes,
                                new_directory, write_json)

class IntegrationError(ValueError):
    pass

def require(condition: bool, code: str) -> None:
    if not condition:
        raise IntegrationError(code)

MAX_FINDING_BYTES = 32768
MAX_TEXT_BYTES = 65536
MAX_FIXTURE_BYTES = 1024 * 1024
MAX_RECORD_BYTES = 8 * 1024 * 1024
MAX_TURNS = 4
MAX_TOOLS = 8
MAX_SCRIPT_ITEMS = 16
LABEL = 'SCRIPTED_OFFLINE_INTEGRATION_NOT_MODEL_OBSERVATIONS'


def json_bytes(value, maximum=MAX_RECORD_BYTES) -> bytes:
    """Reject custom objects, non-string keys, cycles, excessive nesting and NaNs.

    The limits bound the exercised local API. They are not an OS resource sandbox.
    """
    stack = [(value, 0)]; nodes = 0
    while stack:
        item, depth = stack.pop(); nodes += 1
        require(nodes <= 100000 and depth <= 32, 'JSON_COMPLEXITY_LIMIT')
        typ = type(item)
        if typ is dict:
            require(all(type(k) is str for k in item), 'JSON_OBJECT_KEY_TYPE')
            stack.extend((v, depth + 1) for v in item.values())
        elif typ is list:
            stack.extend((v, depth + 1) for v in item)
        elif typ is float:
            require(math.isfinite(item), 'NONFINITE_JSON')
        else:
            require(typ in (str, int, bool, type(None)), 'JSON_VALUE_TYPE')
    try:
        raw = canonical(value)
    except (RevisionError, UnicodeError):
        raise IntegrationError('INVALID_JSON_VALUE') from None
    require(len(raw) <= maximum, 'JSON_SIZE_LIMIT')
    return raw


def load_json(raw, maximum=MAX_FIXTURE_BYTES):
    require(type(raw) in (str, bytes), 'JSON_DOCUMENT_TYPE')
    try:
        size = len(raw.encode('utf-8')) if type(raw) is str else len(raw)
    except UnicodeError:
        raise IntegrationError('JSON_ENCODING') from None
    require(size <= maximum, 'JSON_SIZE_LIMIT')
    # Parent strict_json limits a document to 2 MiB. Large *records* use this
    # identical duplicate/nonfinite policy without changing any parent module.
    import json
    def pairs(items):
        obj = {}
        for key, value in items:
            require(key not in obj, 'DUPLICATE_JSON_KEY'); obj[key] = value
        return obj
    def nonfinite(_):
        raise IntegrationError('NONFINITE_JSON')
    try:
        value = json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)
    except (ValueError, UnicodeError, RecursionError) as exc:
        if isinstance(exc, IntegrationError):
            raise
        raise IntegrationError('INVALID_JSON_DOCUMENT') from None
    json_bytes(value, maximum)
    return value


def fixed_code(exc) -> str:
    value = str(exc)
    return value if re.fullmatch(r'[A-Z][A-Z0-9_]{0,99}', value) else 'INTERNAL_MEASUREMENT_ERROR'


def text_digest(text):
    require(type(text) is str, 'TEXT_REQUIRED')
    try:
        raw = text.encode('utf-8')
    except UnicodeError:
        raise IntegrationError('TEXT_ENCODING') from None
    return sha(raw), len(raw)


def clone(value):
    return load_json(json_bytes(value), MAX_RECORD_BYTES)
