"""Fixture-only collision inventory. Observation argv are inert descriptions."""

from dataclasses import dataclass, field
from hashlib import sha256
from math import isfinite
from pathlib import PurePosixPath
from xml.etree.ElementTree import ParseError

from . import parsers as p

VIRSH = ("/usr/bin/virsh", "--readonly", "--connect", "qemu:///system")
ENVIRONMENT = {"LC_ALL": "C", "LANG": "C"}
DOMAINS = {
    "7a8ec7e4-bdae-44c8-8892-ef6ae76b8610": ("evidence-soc-tracee-lab", "52:54:00:8f:a7:b6"),
    "8fd98c54-b40e-4d85-a925-68d875e60001": ("efs-minimal-target-001", "52:54:00:ef:50:01"),
}
HOST = {
    "links": ("/usr/bin/ip", "-j", "-d", "link", "show"),
    "addresses": ("/usr/bin/ip", "-j", "address", "show"),
    "routes4": ("/usr/bin/ip", "-j", "-4", "route", "show", "table", "all"),
    "routes6": ("/usr/bin/ip", "-j", "-6", "route", "show", "table", "all"),
    "rules4": ("/usr/bin/ip", "-j", "-4", "rule", "show"),
    "rules6": ("/usr/bin/ip", "-j", "-6", "rule", "show"),
    "bridge": ("/usr/bin/bridge", "-j", "link", "show"),
}
STATIC = {
    "uri": VIRSH + ("uri",),
    "networks": VIRSH + ("net-list", "--all", "--uuid"),
    "domain_names": VIRSH + ("list", "--all", "--name"),
    "domain_uuids": VIRSH + ("list", "--all", "--uuid"),
    **HOST,
}
TEMPLATES = {
    ("network", "info"): VIRSH + ("net-info", "{uuid}"),
    ("network", "live"): VIRSH + ("net-dumpxml", "{uuid}"),
    ("network", "persistent"): VIRSH + ("net-dumpxml", "{uuid}", "--inactive"),
    ("domain", "info"): VIRSH + ("dominfo", "{uuid}"),
    ("domain", "live"): VIRSH + ("dumpxml", "{uuid}"),
    ("domain", "persistent"): VIRSH + ("dumpxml", "{uuid}", "--inactive"),
}
XML_BYTES = 131072
RESPONSE_BYTES = 524288
TOTAL_BYTES = 16777216
INTERVAL = 120
OBSERVATION = 4
FINALIZATION = 4
TERMINATION = 1
SENSOR_PATHS = ()


def collect(*args, **kwargs):
    """Public real-host boundary. All invocations refuse immediately."""
    raise PermissionError("real-host backend disabled; local endpoint/nonactivation admission absent")


def argv_for(key):
    if key in STATIC:
        return STATIC[key]
    kind, view, identity = key.split("/")
    p.uuid(identity)
    p.require(kind != "domain" or identity in DOMAINS, "domain outside the closed scope")
    return tuple(identity if arg == "{uuid}" else arg for arg in TEMPLATES[kind, view])


def digest(raw):
    return sha256(raw).hexdigest()


@dataclass(frozen=True)
class Transcript:
    stdout: bytes = b""
    stderr: bytes = b""
    returncode: int = 0
    delay: float | None = 0
    termination_delay: float | None = 0
    completion_known: bool = True


@dataclass(frozen=True)
class SensorView:
    path: str
    sha256: str

    def validate(self, allowed):
        path = PurePosixPath(self.path)
        p.require(path.is_absolute() and str(path) == self.path and '..' not in path.parts
                  and not self.path.startswith(('/dev/', '/proc/', '/sys/'))
                  and allowed == (self,), "selected sensor binding is not admitted")
        p.require(len(self.sha256) == 64 and all(c in "0123456789abcdef" for c in self.sha256),
                  "invalid sensor binding digest")


@dataclass
class _FixtureTransport:
    """Finite transcript lookup. No callbacks and no process, socket or file fallback."""

    transcripts: dict
    clock_context: str | None = "synthetic-monotonic"
    now: float = 0
    persistence_delay: float | None = 0
    finalization_delay: float | None = 0
    persistence_failure: str | None = None
    persisted: dict = field(default_factory=dict)

    def wait(self, delay, deadline):
        p.require(self.clock_context and isfinite(self.now) and self.now >= 0, "unknown clock context")
        if delay is None or self.now + delay > deadline:
            self.now = deadline
            return False
        p.require(isfinite(delay) and delay >= 0, "invalid synthetic elapsed time")
        self.now += delay
        return True

    def persist(self, key, data, deadline):
        p.require(self.wait(self.persistence_delay, deadline), "persistence completion unknown")
        p.require(self.persistence_failure != "write", "evidence write failed")
        self.persisted[key] = data
        actual = self.persisted[key] if self.persistence_failure != "readback" else data + b"!"
        p.require(len(actual) == len(data) and digest(actual) == digest(data), "readback mismatch")
        return {"status": "VERIFIED", "bytes": len(actual), "sha256": digest(actual)}


@dataclass
class Snapshot:
    status: str = "INCOMPLETE"
    passes: list = field(default_factory=list)
    receipts: list = field(default_factory=list)
    error: str | None = None
    started: float | None = None
    finished: float | None = None
    clock_context: str | None = None
    captured_bytes: int = 0
    sensor: dict = field(default_factory=lambda: {
        "scope": "RETAINED_REFERENCE_ONLY", "current_sensor_configuration": None,
        "actual_capture_interface": None, "packet_visibility": "NOT_ESTABLISHED",
    })


def _collect_fixture(transport, sensor=None):
    return _campaign(transport, sensor, SENSOR_PATHS)


def _campaign(transport, sensor, allowed_sensor):
    """Internal transcript simulator. Sensor bindings here refer to fixture bytes only."""
    if type(transport) is not _FixtureTransport:
        raise PermissionError("only the finite fixture transport is supported")
    snapshot = Snapshot(started=transport.now, clock_context=transport.clock_context)
    end = transport.now + INTERVAL
    issue_end = end - FINALIZATION - TERMINATION
    receipts = {}
    for number in (1, 2):
        for key in STATIC:
            _plan(snapshot, receipts, number, key)
        for identity in DOMAINS:
            for view in ("info", "live", "persistent"):
                _plan(snapshot, receipts, number, f"domain/{view}/{identity}")
        if sensor is not None:
            _plan(snapshot, receipts, number, "sensor", sensor)

    def capture(number, key, parse):
        receipt = receipts[number, key]
        p.require(receipt["state"] == "PLANNED", "duplicate observation")
        p.require(transport.now < issue_end, "collection deadline")
        budget = min(TOTAL_BYTES - snapshot.captured_bytes,
                     XML_BYTES if key == "sensor" or "/live/" in key or "/persistent/" in key
                     else RESPONSE_BYTES)
        observation_deadline = transport.now + OBSERVATION
        deadline = min(observation_deadline, issue_end)
        reply = transport.transcripts.get((number, key))
        p.require(type(reply) is Transcript, f"no complete fixture transcript for {key}")
        receipt.update(state="ISSUED", started=transport.now)
        try:
            completed = transport.wait(reply.delay, deadline)
            if not completed:
                terminated = transport.wait(reply.termination_delay, min(deadline + TERMINATION,
                                                                        end - FINALIZATION))
                receipt.update(state="COMPLETED" if terminated else "COMPLETION_UNKNOWN",
                               status="TIMEOUT", signal=9 if terminated else None)
            elif reply.completion_known:
                receipt.update(state="COMPLETED", returncode=max(reply.returncode, 0)
                               if reply.returncode >= 0 else None,
                               signal=-reply.returncode if reply.returncode < 0 else None)
            else:
                receipt["state"] = "COMPLETION_UNKNOWN"
        finally:
            receipt.update(ended=transport.now, elapsed=transport.now - receipt["started"])
        persistence_errors = []
        for label in ("stdout", "stderr"):
            raw = getattr(reply, label)
            p.require(type(raw) is bytes, "non-byte fixture response")
            taken = raw[:budget]
            budget -= len(taken)
            snapshot.captured_bytes += len(taken)
            known = completed and reply.completion_known
            stream = {"bytes": len(taken), "sha256": digest(taken),
                      "original_bytes": len(raw) if known else None,
                      "original_sha256": digest(raw) if known else None,
                      "complete": known and len(raw) == len(taken), "persistence": "PENDING"}
            receipt[label] = stream
            try:
                stream["persistence"] = transport.persist((number, key, label), taken,
                                                          end - FINALIZATION)
            except ValueError as exc:
                stream["persistence"] = {"status": "FAILED_OR_UNKNOWN", "detail": str(exc)}
                persistence_errors.append(str(exc))
        p.require(not persistence_errors, "; ".join(persistence_errors))
        failure = ("global collection deadline" if not completed and issue_end < observation_deadline
                   else "completion unknown or timeout")
        p.require(completed and reply.completion_known, f"{key}: {failure}")
        p.require(all(receipt[k]["complete"] for k in ("stdout", "stderr")),
                  f"{key}: truncated response or aggregate limit")
        p.require(reply.returncode == 0 and not reply.stderr, f"{key}: exit failure or stderr")
        receipt["parser"] = "REFUSED"
        parsed = parse(reply.stdout)
        receipt["parser"] = "ACCEPTED"
        p.require(transport.now <= deadline, f"{key}: observation deadline")
        return parsed

    try:
        transport.wait(0, end)
        if sensor is not None:
            sensor.validate(allowed_sensor)
        for number in (1, 2):
            snapshot.passes.append({})
            _pass(snapshot.passes[-1], number, receipts, snapshot, capture, sensor)
        p.require(snapshot.passes[0] == snapshot.passes[1], "relevant drift between passes")
        p.require(transport.wait(transport.finalization_delay, end), "finalization completion unknown")
        snapshot.status = "NO_RELEVANT_DRIFT_OBSERVED_BETWEEN_TWO_COMPLETE_PASSES"
    except (ValueError, TypeError, KeyError, AttributeError, ParseError, RecursionError) as exc:
        snapshot.error = str(exc)
    finally:
        snapshot.finished = transport.now
        for receipt in snapshot.receipts:
            if receipt["state"] == "PLANNED":
                receipt["state"] = "NOT_ISSUED"
    return snapshot


def _plan(snapshot, receipts, number, key, sensor=None):
    receipt = {"pass": number, "id": key, "planned": True, "state": "PLANNED",
               "argv": None if sensor else argv_for(key),
               "file_binding": vars(sensor) if sensor else None,
               "started": None, "ended": None, "elapsed": None, "utc_start": None, "utc_end": None,
               "returncode": None, "signal": None, "parser": "NOT_RUN", "stdout": None, "stderr": None}
    receipts[number, key] = receipt
    snapshot.receipts.append(receipt)


def _pass(data, number, receipts, snapshot, capture, sensor):
    def observe(key, parse):
        value = capture(number, key, parse)
        data[key] = value
        return value

    def uri(raw):
        p.require(p.decode(raw).splitlines() == ["qemu:///system"], "unexpected connection URI")
        return "qemu:///system"

    observe("uri", uri)
    networks = observe("networks", lambda raw: p.catalogue(raw, p.uuid, 16))
    for identity in networks:
        for view in ("info", "live", "persistent"):
            _plan(snapshot, receipts, number, f"network/{view}/{identity}")
    names = observe("domain_names", lambda raw: p.catalogue(raw, p.name, 64))
    ids = observe("domain_uuids", lambda raw: p.catalogue(raw, p.uuid, 64))
    p.require(len(names) == len(ids) and DOMAINS.keys() <= set(ids) and
              all(subject[0] in names for subject in DOMAINS.values()), "domain catalogues inconsistent")
    network_names = set()
    unresolved_sources = []
    mac_by_view = {"live": set(), "persistent": set()}
    allocations = []
    devices = set()
    for kind, identities in (("network", networks), ("domain", DOMAINS)):
        for identity in identities:
            is_domain = kind == "domain"
            info = observe(f"{kind}/info/{identity}", lambda raw: p.info(raw, identity, is_domain))
            if is_domain:
                expected_name, mac = DOMAINS[identity]
                p.require(info["Name"] == expected_name, info)
            else:
                p.require(info["Name"] not in network_names, "duplicate network name")
                network_names.add(info["Name"])
                if "Bridge" in info:
                    devices.add(info["Bridge"])
            for view, applicable in (("live", info["active"]), ("persistent", info["persistent"])):
                key = f"{kind}/{view}/{identity}"
                if not applicable:
                    receipts[number, key]["state"] = "NOT_APPLICABLE"
                    data[key] = "NOT_APPLICABLE"
                elif is_domain:
                    domain = observe(key, lambda raw: p.domain_xml(raw, info, mac, view == "live"))
                    other_macs = {item[1] for key, item in DOMAINS.items() if key != identity}
                    p.require(not (mac_by_view[view] | other_macs).intersection(domain["macs"]),
                              "ambiguous selected MAC")
                    mac_by_view[view].update(domain["macs"])
                    for nic_mac, source in domain["source_networks"]:
                        if source not in network_names:
                            unresolved_sources.append({
                                "pass": number, "observation": key, "domain_name": expected_name,
                                "domain_uuid": identity, "view": view, "network_name": source,
                                "nic_mac": nic_mac,
                            })
                    for nic in domain["nics"]:
                        for tag, attributes, _, _, _ in nic[3]:
                            if tag in {"source", "target"}:
                                devices.update(v for k, v in attributes if k in {"bridge", "dev"})
                else:
                    network = observe(key, lambda raw: p.network_xml(raw, info))
                    if view == "live" or not info["active"]:
                        p.require(network["bridge"] == info.get("Bridge"), "network bridge contradiction")
                    allocations.extend(network["allocations"])
                    devices.update(network["devices"])

    if unresolved_sources:
        data["unresolved_source_networks"] = unresolved_sources
        raise ValueError(f"unresolved selected-domain source networks: {unresolved_sources!r}")

    links = observe("links", lambda raw: p.parse_links(p.json_rows(raw)))
    addresses, prefixes = observe("addresses", lambda raw: p.parse_addresses(p.json_rows(raw), links))
    data["addresses"] = addresses
    allocations.extend(prefixes)
    for key, family in (("routes4", 4), ("routes6", 6)):
        routes, prefixes = observe(key, lambda raw: p.parse_routes(p.json_rows(raw), family, links))
        data[key] = routes
        allocations.extend(prefixes)
    p.capped(data["routes4"] + data["routes6"], 2048)
    for key in ("rules4", "rules6"):
        observe(key, lambda raw: p.parse_rules(p.json_rows(raw)))
    p.capped(data["rules4"] + data["rules6"], 128)
    observe("bridge", lambda raw: p.parse_bridge(p.json_rows(raw), links))
    if sensor is not None:
        def bind_sensor(raw):
            p.require(digest(raw) == sensor.sha256, "selected sensor bytes do not match binding")
            return digest(raw)
        observe("sensor", bind_sensor)
    data.update(allocations=sorted(set(allocations)), occupied_devices=sorted(devices | links.keys()),
                occupied_network_names=sorted(network_names))
    data["program_count"] = sum(r["state"] == "COMPLETED" and r["argv"] is not None
                                for (pass_number, _), r in receipts.items() if pass_number == number)
    p.require(data["program_count"] <= 65, "program issuance ceiling")
