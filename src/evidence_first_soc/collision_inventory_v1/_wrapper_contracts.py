"""Strict, bounded private wrapper admission."""

import hashlib
import json
import math
import time
from dataclasses import dataclass
from pathlib import PurePosixPath

from . import _admission as admission
from . import _production_admission as production
from ._evidence_store import _validate_name
from .parsers import uuid

_PREFIX = "efs.collision_inventory.wrapper."
_LINEAGE = "8f088d14af3a7f707b71508e921c019ec076fe1cd7ab4e01cc85ee57ac1d883c"
_ACCEPTED = {
    "BACKEND_CONTRACT.json": "4e604ae5bda86c2cb44792c0d8c3c0af7ad5f1b354a875bff498294de7e1ae03",
    "COMMAND_ALLOWLIST.json": "38e0d1f016135b51f38ece5aac363bcd3f678e31c4f90ffa25355c4c7ecec5be",
    "PARSER_POLICY.json": "5d5c76fcbbd1fc50b77441eb665aa690a27189be185de7c2fa1942d911d1a068",
    "SELECTION_POLICY.json": "9f4ac92acf4a954ef2745e157f0723e470a4ba05d585a15f585a1488f51265ba",
}
_POLICIES = frozenset({
    "WRAPPER_CONTRACT.json", "ATTEMPT_LIFECYCLE_POLICY.json", "ADMISSION_BINDING_POLICY.json",
    "FINAL_RESULT_POLICY.json", "EVIDENCE_ENVELOPE_POLICY.json", "AUTHORITY.json",
})
_WORKTREE = "/home/whitehat/Desktop/efs-collision-inventory-001"
_TOKEN = object()


@dataclass(frozen=True)
class _Context:
    cwd: str
    parent: str
    device: int
    inode: int
    custody: str
    clock: str
    build: str
    policies: tuple
    token: object = None


@dataclass(frozen=True)
class _Admitted:
    request: dict
    request_identity: str
    core_identity: str
    binding: admission._Binding
    endpoint: admission._Endpoint
    clients: tuple
    provenance: object


def _hash(raw):
    return hashlib.sha256(raw).hexdigest()


def _canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(",", ":")).encode("ascii")


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _pairs(items):
    result = dict(items)
    _require(len(result) == len(items), "duplicate JSON keys")
    return result


def _bounded(value, depth=0):
    _require(depth <= 8, "JSON depth")
    if type(value) is dict:
        _require(len(value) <= 32, "object field limit")
        for key, member in value.items():
            _bounded(key, depth + 1)
            _bounded(member, depth + 1)
    elif type(value) is list:
        _require(len(value) <= 16, "array limit")
        for member in value:
            _bounded(member, depth + 1)
    elif type(value) is str:
        _require(len(value) <= 1024 and value.isprintable(), "invalid string")
    elif type(value) in (float, int):
        _require(_numeric(value), "invalid number")


def _numeric(value):
    return type(value) in (float, int) and abs(value) <= 2**63 - 1 and math.isfinite(value)


def _decode(raw, limit):
    _require(type(raw) is bytes and 0 < len(raw) <= limit, "serialized byte limit")
    result = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_pairs)
    _bounded(result)
    return result


def _fields(value, names):
    _require(type(value) is dict and set(value) == set(names.split()), "unexpected fields")


def _path(value):
    return (admission._text(value) and value.startswith("/") and not value.startswith("//")
            and str(PurePosixPath(value)) == value and ".." not in PurePosixPath(value).parts)


def _trusted_execution_authorization(token, scope, raw, core, capabilities, authorization,
                                     owner, binding, endpoint, clients):
    return production._authenticate(token, scope, raw, core, capabilities, authorization,
                                    owner, binding, endpoint, clients)


def _receive_wrapper(raw, capabilities, authorization, context, owner, driver_ok, driver_absent=False):
    request = _decode(raw, 65536)
    _fields(request, "schema domain scope endpoint clients authorization network_uuid fresh_uuid")
    synthetic = request["schema"] == _PREFIX + "synthetic.request/1"
    schema = _PREFIX + ("synthetic." if synthetic else "")
    _require(request["schema"] == schema + "request/1"
             and request["domain"] == ("SYNTHETIC" if synthetic else "PRODUCTION"), "request family")
    _require(type(context) is _Context, "context type")
    scope = request["scope"]
    _fields(scope, "attempt source accepted build policies cwd parent device inode custody clock issued not_before expires")
    _require(type(scope["attempt"]) is str, "attempt name")
    _validate_name(scope["attempt"])
    _require(scope["source"] == _LINEAGE and scope["accepted"] == _ACCEPTED, "lineage or policy")
    policies = scope["policies"]
    _require(type(policies) is dict and set(policies) == _POLICIES
             and all(admission._digest(digest) for digest in policies.values())
             and tuple(sorted(policies.items())) == context.policies
             and admission._digest(scope["build"]) and scope["build"] == context.build,
             "wrapper build or policy")
    _require(_path(scope["cwd"]) and scope["cwd"] == context.cwd
             and (synthetic or scope["cwd"] == _WORKTREE), "cwd")
    _require(_path(scope["parent"]) and scope["parent"] != "/" and scope["parent"] == context.parent
             and all(type(scope[key]) is int and scope[key] >= 0 for key in ("device", "inode"))
             and (scope["device"], scope["inode"]) == (context.device, context.inode)
             and admission._digest(scope["custody"]) and scope["custody"] == context.custody,
             "parent custody")
    now = time.monotonic()
    _require(admission._text(scope["clock"]) and scope["clock"] == context.clock
             and all(_numeric(scope[k]) for k in ("issued", "not_before", "expires"))
             and 0 <= scope["issued"] <= scope["not_before"] <= owner.started <= now < owner.issue_end
             and owner.end <= scope["expires"], "clock or lifetime")
    for key in ("network_uuid", "fresh_uuid"):
        if request[key] is not None:
            uuid(request[key], 4)
    _require(type(request["clients"]) is list and len(request["clients"]) == 3
             and type(capabilities) is tuple and len(capabilities) == 4, "capability cardinality")
    identities = [request["endpoint"], *request["clients"], request["authorization"]]
    _require(all(admission._digest(d) for d in identities) and len(set(identities)) == 5,
             "record identities")
    binding = admission._Binding(scope["attempt"], _LINEAGE,
                                 _ACCEPTED["BACKEND_CONTRACT.json"], scope["cwd"])
    core = _hash(_canonical({k: v for k, v in request.items() if k != "authorization"}))
    received = []
    for role, identity, raw_record, payload_fields in zip(
            ("endpoint", "client", "client", "client", "authorization"),
            identities, (*capabilities, authorization),
            ("uri endpoint_identity nonactivation", *("path identity sha256 version client_schema containment",) * 3,
             "core"), strict=True):
        record = _decode(raw_record, 16384)
        _fields(record, "schema scope expires " + payload_fields)
        _require(_hash(raw_record) == identity and record["schema"] == schema + role + "/1"
                 and _canonical(record["scope"]) == _canonical(scope)
                 and _numeric(record["expires"]) and owner.end <= record["expires"] <= scope["expires"],
                 "record scope, identity or lifetime")
        received.append(record)
    endpoint, *clients, auth = received
    _require(auth["core"] == core, "authorization core")
    endpoint = admission._Endpoint(binding, float(endpoint["expires"]), *(
        endpoint[key] for key in ("uri", "endpoint_identity", "nonactivation")))
    clients = tuple(admission._Client(binding, float(row["expires"]), *(
        row[key] for key in ("path", "identity", "sha256", "version", "client_schema", "containment")))
        for row in clients)
    _require(len({client.identity for client in clients}) == 3, "duplicate client identities")
    if synthetic:
        _require(context.token is _TOKEN and driver_ok, "synthetic provenance")
        provenance = admission._SYNTHETIC
    else:
        provenance = _trusted_execution_authorization(context.token, scope, raw, core, capabilities,
                                                      authorization, owner, binding, endpoint, clients)
        _require(driver_absent, "production admission cannot use a test driver")
    admission._receive(binding, endpoint, clients, provenance)
    if not synthetic:
        production._bind(context.token, provenance)
    return _Admitted(request, _hash(raw), core, binding, endpoint, clients, provenance)
