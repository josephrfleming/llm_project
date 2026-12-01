"""Private request and admission boundary. Production provenance is unprovisioned."""

import re
import subprocess
import time
from dataclasses import dataclass
from math import isfinite
from pathlib import PurePosixPath
from types import MappingProxyType

from . import _production_admission as production
from . import controller as c

_PROGRAMS = ("/usr/bin/virsh", "/usr/bin/ip", "/usr/bin/bridge")
_SCHEMA = dict(zip(_PROGRAMS, ("virsh-inventory-v1", "ip-json-inventory-v1",
                              "bridge-json-inventory-v1"), strict=True))
_STATIC = MappingProxyType(dict(c.STATIC))
_TEMPLATES = MappingProxyType(dict(c.TEMPLATES))
_DOMAINS = frozenset(c.DOMAINS)
_ENV = (("LANG", "C"), ("LC_ALL", "C"))
_URI = "qemu:///system"
_DIGEST = re.compile("[0-9a-f]{64}", re.ASCII)
_SYNTHETIC = object()


@dataclass(frozen=True)
class _Binding:
    attempt: str
    source_sha256: str
    contract_sha256: str
    cwd: str


@dataclass(frozen=True)
class _Endpoint:
    binding: _Binding
    expires: float
    uri: str
    endpoint_identity: str
    nonactivation: str


@dataclass(frozen=True)
class _Client:
    binding: _Binding
    expires: float
    path: str
    identity: str
    sha256: str
    version: str
    schema: str
    containment: str


@dataclass(frozen=True)
class _Request:
    key: str
    argv: tuple
    environment: tuple = _ENV


def _request(key, facts):
    if type(key) is not str:
        raise PermissionError("invalid request key")
    if key in _STATIC:
        return _Request(key, _STATIC[key])
    parts = key.split("/")
    if len(parts) != 3:
        raise PermissionError("invalid request key")
    kind, view, uuid = parts
    c.p.uuid(uuid)
    if kind == "network":
        admitted = uuid in facts.get("networks", ())
    elif kind == "domain":
        admitted = uuid in _DOMAINS and uuid in facts.get("domain_uuids", ())
    else:
        admitted = False
    if not admitted or (kind, view) not in _TEMPLATES:
        raise PermissionError("request outside catalogue or allowlist")
    if view != "info":
        info = facts.get(f"{kind}/info/{uuid}", {})
        if info.get("active" if view == "live" else "persistent") is not True:
            raise PermissionError("view outside same-pass applicability")
    argv = tuple(uuid if part == "{uuid}" else part for part in _TEMPLATES[kind, view])
    return _Request(key, argv)


def _text(value):
    return type(value) is str and bool(value) and len(value) <= 256 and value.isprintable()


def _digest(value):
    return type(value) is str and _DIGEST.fullmatch(value) is not None


def _valid_binding(binding):
    return (type(binding) is _Binding and _text(binding.attempt)
            and _digest(binding.source_sha256) and _digest(binding.contract_sha256)
            and _text(binding.cwd) and binding.cwd.startswith("/") and not binding.cwd.startswith("//")
            and str(PurePosixPath(binding.cwd)) == binding.cwd
            and ".." not in PurePosixPath(binding.cwd).parts)


def _same_binding(receipt, binding):
    return (type(receipt.binding) is _Binding and receipt.binding == binding
            and type(receipt.expires) is float and isfinite(receipt.expires)
            and time.monotonic() < receipt.expires)


def _trusted_production_admissions(binding, endpoint, clients, provenance=None):
    return production._trusted(provenance, binding, endpoint, clients)


def _receive(binding, endpoint, clients, provenance):
    if provenance is not _SYNTHETIC and not _trusted_production_admissions(binding, endpoint, clients, provenance):
        raise PermissionError("missing trusted admission provenance")
    if (not _valid_binding(binding) or type(endpoint) is not _Endpoint
            or not _same_binding(endpoint, binding) or type(endpoint.uri) is not str
            or endpoint.uri != _URI
            or not _text(endpoint.endpoint_identity)
            or type(endpoint.nonactivation) is not str or endpoint.nonactivation != "BOUND_LOCAL_READONLY_NONACTIVATING"):
        raise PermissionError("endpoint admission refused")
    if type(clients) is not tuple or len(clients) != len(_PROGRAMS):
        raise PermissionError("client admissions refused")
    for path, client in zip(_PROGRAMS, clients, strict=True):
        if (type(client) is not _Client or not _same_binding(client, binding)
                or type(client.path) is not str or client.path != path or not _text(client.identity) or not _digest(client.sha256)
                or not _text(client.version) or type(client.schema) is not str
                or client.schema != _SCHEMA[path]
                or type(client.containment) is not str or client.containment != "NO_DESCENDANTS_BOUND_TO_EXACT_CLIENT"):
            raise PermissionError(f"client admission refused for {path}")


def _launch(request, facts, binding, endpoint, clients, provenance, inert_driver=None, cutoff=None):
    if (type(request) is not _Request or type(request.argv) is not tuple
            or any(type(arg) is not str for arg in request.argv)
            or type(request.environment) is not tuple
            or any(type(row) is not tuple or any(type(arg) is not str for arg in row)
                   for row in request.environment)
            or request != _request(request.key, facts)):
        raise PermissionError("noncanonical request")
    _receive(binding, endpoint, clients, provenance)
    if provenance is _SYNTHETIC:
        if inert_driver is None:
            raise PermissionError("synthetic admission requires its isolated driver")
        return inert_driver(request)
    if inert_driver is not None:
        raise PermissionError("production admission cannot use a test driver")
    production._guard(request, provenance, cutoff)
    settings = dict(env=dict(_ENV), cwd=binding.cwd, shell=False,
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, close_fds=True, start_new_session=True)
    if provenance.test_only:
        from ._single_use_wrapper import _InertDriver

        driver = provenance.fixture_driver
        if type(driver) is not _InertDriver:
            raise PermissionError("invalid nonproduction fixture driver")
        if time.monotonic() >= cutoff:
            raise TimeoutError("production observation cutoff")
        process = _InertDriver.__call__(driver, request)
        # Record the intended observation separately from the fixed inert child.
        provenance.fixture_issuances.append((request.argv, settings))
        return process
    if time.monotonic() >= cutoff:
        raise TimeoutError("production observation cutoff")
    return subprocess.Popen(request.argv, **settings)
