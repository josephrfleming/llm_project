import hashlib
import json

def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def stable_id(prefix: str, *parts: str) -> str:
    return prefix + "_" + digest(json.dumps(parts, ensure_ascii=False, separators=(",", ":")).encode())
