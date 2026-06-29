from copy import deepcopy
from hashlib import sha256
from typing import Any


def sha256_hex(value: str) -> str:
    return sha256(value.encode("utf-8")).hexdigest()


def hash_raw_string_values(evidence: dict[str, Any]) -> dict[str, Any]:
    hashed = deepcopy(evidence)
    raw = hashed.get("raw")
    if isinstance(raw, dict):
        hashed["raw"] = _hash_raw_object(raw)
    return hashed


def _hash_raw_object(raw: dict[str, Any]) -> dict[str, Any]:
    return {key: _hash_raw_value(value) for key, value in raw.items()}


def _hash_raw_value(value: Any) -> Any:
    if isinstance(value, str):
        return {
            "hash_alg": "sha256",
            "raw_value_hash": sha256_hex(value),
            "value_type": "string",
        }
    if isinstance(value, dict):
        return _hash_raw_object(value)
    if isinstance(value, list):
        return [_hash_raw_value(item) for item in value]
    return value
