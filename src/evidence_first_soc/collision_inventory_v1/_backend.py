"""Private, single-attempt acquisition using the accepted pass and parser seam."""

import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from math import isfinite
from xml.etree.ElementTree import ParseError

from . import controller as c
from ._admission import _SYNTHETIC, _launch, _receive, _request
from ._capture import _capture_owned
from ._evidence_store import _EvidenceStore
from ._supervision import _CleanupDeadline, _Deadline, _OperationRefused, _supervise
from .selection import STABLE


@dataclass
class _AttemptResult:
    snapshot: c.Snapshot
    deadline: float
    issuance: list = field(default_factory=lambda: [0, 0])
    operations: list = field(default_factory=list)
    evidence_state: str = "NOT_CREATED"
    manifest: dict | None = None
    actual_selection: None = None


def _utc():
    return datetime.now(timezone.utc).isoformat()


def _json(value):
    return json.dumps(value, sort_keys=True).encode()


def _collect_private(parent_fd, binding, endpoint, clients, provenance=None, *,
                     inert_driver=None, inherited_deadline=None, evidence_namespace=None):
    if evidence_namespace is not None and (
            type(evidence_namespace) is not str or evidence_namespace != "backend"
            or inherited_deadline is None):
        raise PermissionError("invalid inherited evidence namespace")
    if inherited_deadline is None:
        owner = _Deadline()
    else:
        owner = inherited_deadline
        now = time.monotonic()
        if (type(owner) is not _Deadline or type(owner.started) not in (int, float)
                or not now - 120 <= owner.started <= now or not isfinite(owner.started)
                or not now < owner.issue_end):
            raise PermissionError("invalid inherited deadline")
    snapshot = c.Snapshot(started=owner.started, clock_context="private-monotonic")
    result = _AttemptResult(snapshot, owner.end)
    receipts = {}
    saved = set()
    store = None
    unresolved = set()
    latest = None

    def operate(label, cutoff, work):
        try:
            return _supervise(label, cutoff, work)
        except _OperationRefused as error:
            result.operations.append(error.record)
            if error.record["state"] == "COMPLETION_UNKNOWN":
                unresolved.add(label)
            raise

    def save(name, raw, cutoff=owner.storage_end):
        operate(f"persist:{name}", cutoff, lambda: store.write(name, raw))
        saved.add(name)

    def refuse_observation(receipt, prefix, cutoff, error):
        if isinstance(error, _OperationRefused):
            failure = error.record
        else:
            failure = {"operation": "observation-closeout",
                       "state": "COMPLETED_LATE" if time.monotonic() >= cutoff else "FAILED",
                       "worker": None}
        files = receipt.get("files", {})
        verified = sorted(name for name in files.values() if name in saved)
        partial = prefix + ".json"
        receipt.update(state=failure["state"], parser_eligible=False,
                       final_observation_failure=True, closeout_failure=failure,
                       verified_stream_files=verified,
                       capture_record_persistence=("VERIFIED_PARTIAL" if partial in saved else
                                                   "UNVERIFIED" if failure["operation"] == f"persist:{partial}"
                                                   else "NOT_ATTEMPTED"),
                       persistence="FAILED_OR_UNKNOWN", failure_record_persistence="NOT_SAVED")
        if unresolved or time.monotonic() >= cutoff:
            return
        failure_name = prefix + ".failure.json"
        try:
            record = {key: value for key, value in receipt.items() if key != "failure_record_persistence"}
            save(failure_name, _json(record), cutoff)
        except _OperationRefused as refused:
            receipt["failure_record_persistence"] = refused.record["state"]
        else:
            receipt.update(failure_record_persistence="VERIFIED", failure_record=failure_name)
            if len(verified) == 2 and receipt["capture_record_persistence"] == "NOT_ATTEMPTED":
                receipt["persistence"] = "RECEIPT_AND_STREAMS_VERIFIED"

    def capture(number, key, parse):
        nonlocal latest
        receipt = receipts[number, key]
        latest = receipt
        facts = snapshot.passes[-1]
        request = _request(key, facts)
        c.p.require(receipt["state"] == "PLANNED" and receipt["argv"] == request.argv,
                    "observation plan mismatch")
        c.p.require(result.issuance[number - 1] < 65 and sum(result.issuance) < 130,
                    "observation issuance ceiling")
        started = time.monotonic()
        cutoff = min(started + c.OBSERVATION, owner.issue_end)
        c.p.require(started < cutoff, "observation reserve exhausted")
        _receive(binding, endpoint, clients, provenance)
        remaining = c.TOTAL_BYTES - snapshot.captured_bytes
        cap = c.XML_BYTES if "/live/" in key or "/persistent/" in key else c.RESPONSE_BYTES
        prefix = f"p{number}-{result.issuance[number - 1]:02}"
        receipt.update(state="ISSUANCE_PENDING", started=started, utc_start=_utc(),
                       containment="UNRESOLVED", persistence="PENDING",
                       observation_deadline=cutoff, remaining_before=remaining, files={},
                       parser_eligible=False)
        result.issuance[number - 1] += 1
        ownership = {"stage": "launch", "pid": None}
        cleanup = _CleanupDeadline(cutoff, owner.storage_end, c.TERMINATION)

        def acquire():
            if time.monotonic() >= cutoff:
                raise TimeoutError("launch cutoff reached before issuance")
            child = _launch(request, facts, binding, endpoint, clients, provenance, inert_driver, cutoff)
            ownership.update(stage="capture_or_cleanup", pid=child.pid)
            return _capture_owned(child, started=started, deadline=owner.end,
                                  response_cap=cap, remaining_bytes=remaining, cleanup=cleanup)

        try:
            try:
                captured = operate("launch/capture/cleanup", cleanup, acquire)
            except _OperationRefused as error:
                ended = time.monotonic()
                error.record["cutoff"] = cleanup.end
                receipt.update(capture_status="COMPLETION_UNKNOWN", ended=ended,
                               elapsed=ended - started, utc_end=_utc(),
                               ownership_at_return=dict(ownership), cleanup_deadline=cleanup.actual)
                raise

            streams = {"stdout": captured.stdout, "stderr": captured.stderr}
            snapshot.captured_bytes += sum(len(s.prefix) for s in streams.values())
            # Reap and EOF require the separately admitted no-descendants contract.
            containment = captured.status == "COMPLETED" and captured.returncode is not None
            if inert_driver is not None:
                containment = containment and inert_driver.no_descendants is True
            eligible_capture = captured.parser_eligible and containment
            receipt.update(state="CLOSEOUT_PENDING", capture_status=captured.status,
                           pid=ownership["pid"], ended=captured.ended, cleanup_deadline=cleanup.actual,
                           elapsed=captured.ended - started, utc_end=_utc(),
                           returncode=captured.returncode if (captured.returncode or 0) >= 0 else None,
                           signal=-captured.returncode if (captured.returncode or 0) < 0 else None,
                           timed_out=captured.timed_out, termination_requests=captured.termination_requests,
                           containment="ESTABLISHED_BY_ADMITTED_CONTRACT" if containment else "UNRESOLVED",
                           parser_eligible=False)
            for label, stream in streams.items():
                name = f"{prefix}.{label}"
                receipt[label] = stream.receipt()
                receipt["files"][label] = name
                save(name, stream.prefix, cutoff if eligible_capture else owner.storage_end)
            receipt["persistence"] = "STREAMS_VERIFIED"
            c.p.require(eligible_capture, f"{key}: incomplete, late or containment unresolved")
            receipt["parser"] = "UNVERIFIED"
            value = operate(f"parse:{key}", cutoff, lambda: parse(captured.stdout.prefix))
            receipt["parser"] = "ACCEPTED"
            # Immutable capture record. Only the returned observation and a
            # timely campaign summary can carry final eligibility.
            save(prefix + ".json", _json(receipt), cutoff)
            c.p.require(time.monotonic() < cutoff, f"{key}: observation persistence deadline")
        except (_OperationRefused, ValueError) as error:
            refuse_observation(receipt, prefix, cutoff, error)
            raise
        receipt.update(state="COMPLETED", parser_eligible=True,
                       persistence="RECEIPT_AND_STREAMS_VERIFIED",
                       capture_record_persistence="VERIFIED_PARTIAL")
        latest = None
        return value

    def close():
        nonlocal store
        current, store = store, None
        operate("store-close", owner.end, lambda: current.__exit__())

    try:
        for number in (1, 2):
            for key in c.STATIC:
                c._plan(snapshot, receipts, number, key)
            for identity in c.DOMAINS:
                for view in ("info", "live", "persistent"):
                    c._plan(snapshot, receipts, number, f"domain/{view}/{identity}")

        _receive(binding, endpoint, clients, provenance)
        if (provenance is _SYNTHETIC and not callable(inert_driver)
                or provenance is not _SYNTHETIC and inert_driver is not None):
            raise PermissionError("wrong driver for admission provenance")
        result.evidence_state = "INITIALIZATION_PENDING"
        store = operate("attempt-initialize", owner.issue_end,
                        lambda: _EvidenceStore(parent_fd, evidence_namespace or binding.attempt))
        result.evidence_state = "PARTIAL_OR_UNVERIFIED"
        for number in (1, 2):
            latest = None
            snapshot.passes.append({})
            c._pass(snapshot.passes[-1], number, receipts, snapshot, capture, None)
        latest = None
        c.p.require(snapshot.passes[0] == snapshot.passes[1], "relevant drift between passes")
        for receipt in snapshot.receipts:
            if receipt["state"] == "PLANNED":
                receipt["state"] = "NOT_ISSUED"
        summary = {"receipts": snapshot.receipts, "issuance": result.issuance,
                   "captured_bytes": snapshot.captured_bytes, "deadline": owner.end,
                   "actual_selection": None, "sensor": snapshot.sensor}
        save("campaign.json", _json(summary))
        result.manifest = operate("manifest-finalize", owner.end, lambda: store.finalize(saved))
        close()
        c.p.require(time.monotonic() < owner.end, "attempt deadline")
        result.evidence_state = "FINAL_MANIFEST_VERIFIED"
        snapshot.status = STABLE
    except (PermissionError, ValueError, TypeError, KeyError, AttributeError,
            ParseError, RecursionError, _OperationRefused) as error:
        snapshot.error = str(error)
        if latest is not None and not latest.get("final_observation_failure"):
            latest.update(state="FAILED", parser_eligible=False, final_observation_failure=True,
                          failure_record_persistence="NOT_SAVED")
        if unresolved:
            result.evidence_state = "UNRESOLVED_OPERATION"
        if store is not None and unresolved <= {"launch/capture/cleanup"}:
            try:
                close()
            except _OperationRefused:
                result.evidence_state = "UNRESOLVED_OPERATION" if unresolved else "CLOSE_UNVERIFIED"
    finally:
        for receipt in snapshot.receipts:
            if receipt["state"] == "PLANNED":
                receipt["state"] = "NOT_ISSUED"
        snapshot.finished = time.monotonic()
        if snapshot.finished >= owner.end and snapshot.status == STABLE:
            snapshot.status = "INCOMPLETE"
            snapshot.error = "attempt deadline"
            result.evidence_state = "PARTIAL_OR_UNVERIFIED"
    return result
