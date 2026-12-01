"""Private production trust and launch continuity. No protected loader is installed."""

import json
import threading
import time
from dataclasses import dataclass, field
from math import isfinite

from . import controller

_STATIC = tuple(controller.STATIC.items())
_TEMPLATES = tuple(controller.TEMPLATES.items())

# The separately reviewed protected caller must supply these source-bound
# bindings. Neither a request nor a context can install them.
_PROTECTED = None
_KIND = "efs.collision_inventory.production."
_ROLES = ("endpoint", "virsh", "ip", "bridge")
_PROGRAMS = ("/usr/bin/virsh", "/usr/bin/ip", "/usr/bin/bridge")
_AUTHORITY = "OWNER_APPROVED_SINGLE_ATTEMPT"
_ISSUER = "PROTECTED_EXECUTION_ENVELOPE_ISSUER"
_SEAL = object()


@dataclass(frozen=True)
class _Material:
    root: bytes
    evidence: tuple
    _lock: object = field(default_factory=threading.Lock, init=False, repr=False)
    _admitted: object = field(default=None, init=False, repr=False)

    def capture_audit(self):
        admitted = self._admitted
        if admitted is None:
            return {"records": [], "status": "NO_ADMISSION", "persistence": "UNSAVED_CALLER_CAPTURE_REQUIRED"}
        return admitted.capture_audit()


@dataclass(frozen=True)
class _Pins:
    root_sha256: str
    issuer: str
    source_review: str
    capability_review: str
    build: str
    extra_policies: tuple


@dataclass(frozen=True)
class _TestTrust:
    """Explicit isolated adapter with a dedicated recording issuance path."""

    pins: _Pins
    observe: object
    fixture_rows: tuple


@dataclass(frozen=True)
class _TestInput:
    trust: _TestTrust
    material: _Material


@dataclass(frozen=True)
class _Lane:
    pins: _Pins
    observe: object


@dataclass(frozen=True)
class _Production:
    lane: _Lane | _TestTrust
    test_only: bool
    owner: object
    binding: object
    endpoint: object
    clients: tuple
    objects: tuple
    identities: tuple
    seal: object
    fixture_driver: object
    fixture_issuances: list = field(default_factory=list, init=False, compare=False)
    audit: list = field(default_factory=list, compare=False)
    audit_bytes: int = field(default=0, compare=False)
    audit_incomplete: bool = field(default=False, compare=False)

    def capture_audit(self):
        # Immutable snapshots of the latest available metadata. A pending
        # guard is unknown at capture time even if it eventually returns.
        records = tuple(self.audit)
        decoded = [json.loads(raw) for raw in records]
        return {
            "records": decoded,
            "status": ("INCOMPLETE" if self.audit_incomplete else
                       "COMPLETION_UNKNOWN" if any(row["state"] == "COMPLETION_UNKNOWN" for row in decoded)
                       else "COMPLETE_IN_MEMORY"),
            "persistence": "UNSAVED_CALLER_CAPTURE_REQUIRED",
        }


def _fixture_key(key):
    if any(key == name for name, _ in _STATIC):
        return True
    parts = key.split("/")
    if len(parts) != 3 or not any(tuple(parts[:2]) == template for template, _ in _TEMPLATES):
        return False
    try:
        controller.p.uuid(parts[2])
    except ValueError:
        return False
    return True


def _trust(token):
    from ._single_use_wrapper import _InertDriver

    if type(token) is _TestInput and type(token.trust) is _TestTrust:
        trust = token.trust
        driver = _InertDriver(trust.fixture_rows)
        if (callable(trust.observe) and driver.valid()
                and all(_fixture_key(row[0]) for batch in driver.rows for row in batch)):
            return trust, token.material, True, driver
    if type(_PROTECTED) is _Lane and type(token) is _Material:
        return _PROTECTED, token, False, None
    raise ValueError("production root/context unprovisioned")


def _authenticate(token, scope, raw, core, capabilities, authorization, owner, binding, endpoint, clients):
    # Imports are local to keep the existing wrapper decoder the single JSON
    # validation implementation.
    from ._wrapper_contracts import _canonical, _decode, _fields, _hash, _require
    from ._admission import _digest

    lane, material, test_only, driver = _trust(token)
    pins = lane.pins
    _require(type(material) is _Material and type(pins) is _Pins
             and _digest(pins.root_sha256), "protected root material")
    root = _decode(material.root, 32768)
    _require(_hash(material.root) == pins.root_sha256, "protected root identity")
    _fields(root, "schema issuer_role issuer source_review capability_review build extra_policies scope "
                  "request capabilities evidence execution")
    _require(root["schema"] == _KIND + "root/1" and root["issuer_role"] == _ISSUER
             and all(_digest(root[key]) for key in ("issuer", "source_review", "capability_review"))
             and (root["issuer"], root["source_review"], root["capability_review"])
             == (pins.issuer, pins.source_review, pins.capability_review)
             and root["build"] == scope["build"] == pins.build and root["request"] == _hash(raw)
             and _canonical(root["scope"]) == _canonical(scope), "issuer, review, build or scope")
    _fields(root["extra_policies"], "PRODUCTION_INTEGRATION_CONTRACT.json PRODUCTION_TRUST_POLICY.json "
                                   "PRODUCTION_CONTINUITY_POLICY.json")
    _require(all(_digest(value) for value in root["extra_policies"].values())
             and tuple(sorted(root["extra_policies"].items())) == pins.extra_policies,
             "production policy pins")
    _require(root["capabilities"] == [_hash(record) for record in capabilities], "protected capability pins")
    execution = root["execution"]
    _fields(execution, "authority authorization core")
    _require(execution == {"authority": _AUTHORITY, "authorization": _hash(authorization), "core": core},
             "protected execution authorization")

    raw_evidence = material.evidence
    _require(type(raw_evidence) is tuple and len(raw_evidence) == 4, "detached evidence cardinality")
    documents = tuple(_decode(item, 32768) for item in raw_evidence)
    evidence_hashes = tuple(map(_hash, raw_evidence))
    _require(root["evidence"] == list(evidence_hashes) and len(set(evidence_hashes)) == 4,
             "protected detached evidence pins")
    objects = []
    profiles = {}
    for index, (role, document, identity) in enumerate(zip(_ROLES, documents, root["capabilities"], strict=True)):
        _fields(document, "schema role capability review clock boot custody expires facts")
        _require(document["schema"] == _KIND + "evidence/1" and document["role"] == role
                 and document["capability"] == identity and document["review"] == root["capability_review"]
                 and document["clock"] == scope["clock"] and _digest(document["boot"])
                 and document["boot"] == documents[0]["boot"]
                 and document["custody"] == scope["custody"]
                 and type(document["expires"]) in (float, int)
                 and owner.end <= document["expires"] <= scope["expires"], "detached evidence scope")
        facts = document["facts"]
        if role == "endpoint":
            _endpoint_facts(facts, endpoint)
        else:
            _client_facts(facts, clients[index - 1])
        for path, raw_profile in _profiles(facts["profiles"]).items():
            _require(profiles.setdefault(path, raw_profile) == raw_profile, "inconsistent shared profile")
        # Query by an exact role/object selector. The adapter receives no
        # expected metadata to echo back as a current observation.
        checks = [((role, "scope", document["clock"]),
                   {key: document[key] for key in ("clock", "boot", "custody")})]
        checks.extend(((role, "profile", row["metadata"]["path"]), row) for row in facts["profiles"])
        if role == "endpoint":
            checks.extend(((role, "hop", row["socket"]["path"]), row) for row in facts["hops"])
            profile = {key: value for key, value in facts.items() if key not in ("hops", "profiles")}
            checks.append(((role, "route", endpoint.uri), profile))
        else:
            checks.append(((role, "executable", facts["executable"]["path"]),
                           {key: value for key, value in facts.items() if key != "profiles"}))
        objects.append(tuple((selector, _canonical(expected)) for selector, expected in checks))
    _require(len(profiles) <= 16, "shared profile limit")
    return _Production(lane, test_only, owner, binding, endpoint, clients, tuple(objects),
                       (pins.root_sha256, root["request"], tuple(root["capabilities"]), evidence_hashes,
                        execution["authorization"], execution["core"]), _SEAL, driver)


def _bind(token, admitted):
    material = token.material if admitted.test_only else token
    if not material._lock.acquire(blocking=False):
        raise ValueError("production context binding in progress")
    try:
        if material._admitted is not None:
            raise ValueError("production context already bound")
        object.__setattr__(material, "_admitted", admitted)
    finally:
        material._lock.release()


def _path_facts(row, kind, path=None):
    from ._wrapper_contracts import _fields, _path, _require
    _fields(row, "path type device inode uid gid mode components acl custody")
    _require(_path(row["path"]) and (path is None or row["path"] == path)
             and row["path"].count("/") <= 32 and row["type"] == kind
             and all(type(row[k]) is int and row[k] >= 0 for k in ("device", "inode", "uid", "gid", "mode"))
             and row["mode"] >> 12 == {"socket": 12, "regular": 8}[kind]
             and all(_is_digest(row[k]) for k in ("components", "acl", "custody")),
             "continuity path metadata")


def _is_digest(value):
    from ._admission import _digest
    return _digest(value)


def _profiles(value):
    from ._wrapper_contracts import _canonical, _fields, _require
    _require(type(value) is list and len(value) <= 16, "profile limit")
    paths = {}
    for row in value:
        _fields(row, "metadata sha256 size")
        _path_facts(row["metadata"], "regular")
        path = row["metadata"]["path"]
        _require(path not in paths and _is_digest(row["sha256"]) and type(row["size"]) is int
                 and 0 < row["size"] <= 1048576, "profile identity")
        paths[path] = _canonical(row)
    return paths


def _endpoint_facts(facts, endpoint):
    from ._wrapper_contracts import _fields, _require
    _fields(facts, "identity uri access actor namespace activation fallback authentication hops profiles")
    _require(facts["identity"] == endpoint.endpoint_identity and facts["uri"] == endpoint.uri
             and facts["access"] == "READ_ONLY" and facts["activation"] == "EXCLUDED"
             and facts["fallback"] == "EXCLUDED" and facts["authentication"] == "NONINTERACTIVE_BOUND"
             and _is_digest(facts["actor"]) and _is_digest(facts["namespace"])
             and type(facts["hops"]) is list and 1 <= len(facts["hops"]) <= 4,
             "endpoint profile")
    paths = set()
    for hop in facts["hops"]:
        _fields(hop, "socket listener relationship active")
        _path_facts(hop["socket"], "socket")
        path = hop["socket"]["path"]
        _require(path not in paths and all(_is_digest(hop[k]) for k in ("listener", "relationship"))
                 and hop["active"] is True, "active endpoint listener")
        paths.add(path)


def _client_facts(facts, client):
    from ._wrapper_contracts import _fields, _require
    _fields(facts, "executable identity sha256 size version schema containment templates runtime profiles")
    _path_facts(facts["executable"], "regular", client.path)
    _require(all(facts[k] == getattr(client, k) for k in ("identity", "sha256", "version", "schema", "containment"))
             and type(facts["size"]) is int and 0 < facts["size"] <= 67108864
             and _is_digest(facts["runtime"]) and facts["templates"] == _templates(client.path),
             "client executable/profile")


def _templates(path):
    return sorted([key for key, argv in _STATIC if argv[0] == path]
                  + ["/".join(key) for key, argv in _TEMPLATES if argv[0] == path])


def _trusted(provenance, binding, endpoint, clients):
    return (type(provenance) is _Production and provenance.seal is _SEAL
            and (type(provenance.lane) is _TestTrust and provenance.test_only is True
                 or type(_PROTECTED) is _Lane and provenance.lane is _PROTECTED
                 and provenance.test_only is False and provenance.fixture_driver is None)
            and provenance.binding == binding and provenance.endpoint == endpoint
            and provenance.clients == clients)


def _guard(request, provenance, cutoff):
    from ._wrapper_contracts import _canonical

    def check():
        if time.monotonic() >= cutoff:
            raise TimeoutError("production observation cutoff")

    now = time.monotonic()
    if (type(cutoff) is not float or not isfinite(cutoff)
            or cutoff <= provenance.owner.started or cutoff > provenance.owner.issue_end
            or cutoff - now > controller.OBSERVATION):
        raise PermissionError("invalid production observation cutoff")
    audit = provenance.audit
    if len(audit) >= 130:
        object.__setattr__(provenance, "audit_incomplete", True)
        raise PermissionError("continuity audit limit")
    index = len(audit)
    root, request_identity, capabilities, evidence, authorization, core = provenance.identities
    record = {"request_key": request.key, "cutoff": cutoff, "started": now,
              "root": root, "request": request_identity, "capabilities": capabilities,
              "evidence": evidence, "authorization": authorization, "core": core,
              "state": "COMPLETION_UNKNOWN"}

    def save(state):
        record["state"] = state
        raw = _canonical(record)
        size = provenance.audit_bytes + len(raw) - (len(audit[index]) if index < len(audit) else 0)
        if len(raw) > 2048 or size > 524288:
            object.__setattr__(provenance, "audit_incomplete", True)
            raise PermissionError("continuity audit bytes")
        if index < len(audit):
            audit[index] = raw
        else:
            audit.append(raw)
        object.__setattr__(provenance, "audit_bytes", size)

    save("COMPLETION_UNKNOWN")
    try:
        # The protected adapter is independently source-bound. It remeasures
        # only the named object's finite profile, with no endpoint connection.
        # Every invocation is bracketed by the original backend cutoff.
        which = _PROGRAMS.index(request.argv[0]) + 1
        for check_group in (provenance.objects[0], provenance.objects[which]):
            for selector, expected in check_group:
                check()
                observed = provenance.lane.observe(selector, cutoff)
                check()
                if type(observed) is not bytes or len(observed) != len(expected) or observed != expected:
                    raise PermissionError("bound production continuity changed")
        check()
    except BaseException:
        record["finished"] = time.monotonic()
        save("LATE" if record["finished"] >= cutoff else "REFUSED")
        raise
    record["finished"] = time.monotonic()
    save("CONTINUITY_VERIFIED")
