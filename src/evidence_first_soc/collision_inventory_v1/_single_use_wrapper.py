"""Private single-use execution envelope. No public entry point."""

import base64
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from subprocess import Popen as _popen_inert

from . import _admission, _backend, controller, selection
from ._evidence_store import _EvidenceStore
from ._supervision import _Deadline, _OperationRefused, _supervise
from ._wrapper_contracts import _canonical, _hash, _receive_wrapper
from ._wrapper_evidence import _NAMES, _claim, _parent_matches, _save

_INTERPRETER = sys.executable
_CHILD = (
    "import base64,sys\n"
    "for stream,value in zip((sys.stdout.buffer,sys.stderr.buffer),sys.argv[1:3]):\n"
    "    stream.write(base64.b64decode(value,validate=True))\n"
    "raise SystemExit(int(sys.argv[3]))\n"
)


@dataclass(frozen=True)
class _InertDriver:
    rows: tuple
    no_descendants = True
    _pass: int = field(default=-1, init=False)

    def valid(self):
        return (os.path.isabs(_INTERPRETER) and type(self.rows) is tuple and len(self.rows) == 2
                and all(type(batch) is tuple and len(batch) <= 65
                        and all(type(row) is tuple and len(row) == 4 and type(row[0]) is str
                                and len(row[0]) <= 128
                                and all(type(raw) is bytes and len(raw) <= 32768 for raw in row[1:3])
                                and type(row[3]) is int and 0 <= row[3] <= 255 for row in batch)
                        and len({row[0] for row in batch}) == len(batch) for batch in self.rows))

    def __call__(self, request):
        if request.key == "uri":
            object.__setattr__(self, "_pass", self._pass + 1)
        if not 0 <= self._pass < len(self.rows):
            raise PermissionError("inert pass outside fixture")
        for key, stdout, stderr, code in self.rows[self._pass]:
            if key == request.key:
                break
        else:
            raise PermissionError("observation outside inert fixture")
        payload = [base64.b64encode(raw).decode("ascii") for raw in (stdout, stderr)]
        return _popen_inert([_INTERPRETER, "-I", "-B", "-c", _CHILD, *payload, str(code)],
                           env=dict(_admission._ENV), shell=False, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True,
                           start_new_session=True)


@dataclass(frozen=True)
class _Handle:
    request: bytes
    capabilities: tuple
    authorization: bytes
    driver: object = None
    _lock: object = field(default_factory=threading.Lock, init=False, repr=False)
    _used: bool = field(default=False, init=False)

    def consume(self):
        if not self._lock.acquire(blocking=False):
            raise ValueError("request consumption in progress")
        try:
            if self._used:
                raise ValueError("request already consumed")
            object.__setattr__(self, "_used", True)
        finally:
            self._lock.release()


def _campaign_facts(result, owner):
    if type(result) is not _backend._AttemptResult or type(result.snapshot) is not controller.Snapshot:
        raise ValueError("unexpected backend result type")
    snap = result.snapshot
    issued = [row for row in snap.receipts if row.get("state") not in ("NOT_ISSUED", "NOT_APPLICABLE")]
    states = set()
    if (result.evidence_state == "UNRESOLVED_OPERATION"
            or any(op["state"] == "COMPLETION_UNKNOWN"
                   or op["state"] == "COMPLETED_LATE" and op["operation"] in
                   ("attempt-initialize", "store-close") for op in result.operations)):
        states.add("COMPLETION_UNKNOWN")
    if any(row.get("containment") != "ESTABLISHED_BY_ADMITTED_CONTRACT" for row in issued):
        states.add("TERMINATION_OR_CONTAINMENT_UNCERTAIN")
    if (result.evidence_state != "FINAL_MANIFEST_VERIFIED" or not result.manifest
            or any(row.get("persistence") != "RECEIPT_AND_STREAMS_VERIFIED" for row in issued)):
        states.add("PERSISTENCE_OR_READBACK_UNCERTAIN")
    stable = (
        not states and not result.operations and snap.status == selection.STABLE
        and snap.error is None and len(snap.passes) == 2 and snap.passes[0] == snap.passes[1]
        and len(result.issuance) == 2 and all(type(n) is int and 0 < n <= 65 for n in result.issuance)
        and sum(result.issuance) == len(issued) <= 130
        and [sum(row["pass"] == i for row in issued) for i in (1, 2)] == result.issuance
        and all(row["state"] == "COMPLETED" and row["parser_eligible"] is True for row in issued)
        and type(snap.captured_bytes) is int and 0 <= snap.captured_bytes <= controller.TOTAL_BYTES
        and result.deadline == owner.end and snap.started == owner.started
        and owner.started <= snap.finished < owner.end
    )
    return {
        "status": snap.status, "error": snap.error, "deadline": result.deadline,
        "started": snap.started, "finished": snap.finished, "clock_context": snap.clock_context,
        "issuance": result.issuance, "captured_bytes": snap.captured_bytes,
        "receipts": snap.receipts, "operations": result.operations, "manifest": result.manifest,
        "evidence_state": result.evidence_state, "equal_two_passes": stable,
        "uncertainties": sorted(states), "sensor": snap.sensor,
    }


def _execute(handle, context, parent_fd):
    owner = _Deadline()
    terminal = {
        "schema": "efs.collision_inventory.wrapper.result/1",
        "campaign": "REQUEST_REFUSED_BEFORE_ISSUANCE", "lifetime": "TIMELY",
        "persistence": "NOT_CREATED", "selection": None, "qualification": None,
        "evidence_domain": None, "host_execution_authority": False,
        "host_observation_authority": False, "actual_selection": None,
        "current_sensor_configuration": None, "actual_capture_interface": None,
        "packet_visibility": "NOT_ESTABLISHED", "no_retry": True, "consumed": False,
        "started": owner.started, "deadline": owner.end, "uncertainties": [],
        "operations": [], "backend": None, "wrapper_manifest": None, "wrapper_metadata_bytes": 0,
        "error": None, "outstanding_resources": None, "request": None,
        "request_identity": None, "core_identity": None, "attempt_path": None, "finished": None,
        "pending_candidate_verified": False, "terminal_return_storage": "CALLER_RECEIPT_REQUIRED",
    }
    outer = store = None
    parent = {"fd": None}
    can_close = True

    def operate(name, work, cutoff=owner.end):
        return _supervise(name, cutoff, work)

    def bind_parent(scope):
        parent["fd"] = os.dup(parent_fd)
        _parent_matches(parent["fd"], scope)

    def record(error):
        nonlocal can_close
        terminal["error"] = str(error)
        if isinstance(error, _OperationRefused):
            terminal["operations"].append(error.record)
            if error.record["state"] in ("COMPLETION_UNKNOWN", "COMPLETED_LATE"):
                can_close = False
                terminal["uncertainties"].append("COMPLETION_UNKNOWN")
                terminal["outstanding_resources"] = {
                    "operation": error.record["operation"], "worker": error.record["worker"],
                    "caller_parent_fd_may_be_owned": (parent_fd if error.record["operation"] in
                                                      ("parent-binding",) else None),
                    "owned_parent_fd": parent["fd"],
                    "outer_fd": None if outer is None else outer.fd,
                    "wrapper_fd": None if store is None else store.fd,
                }

    try:
        if type(handle) is not _Handle or type(parent_fd) is not int:
            raise ValueError("handle or parent descriptor")
        driver = handle.driver
        admitted = _receive_wrapper(handle.request, handle.capabilities, handle.authorization,
                                    context, owner, type(driver) is _InertDriver and driver.valid(),
                                    driver_absent=driver is None)
        scope = admitted.request["scope"]
        operate("parent-binding", lambda: bind_parent(scope), owner.issue_end)
        handle.consume()
        provenance = admitted.provenance
        nonproduction = provenance is _admission._SYNTHETIC or provenance.test_only
        terminal.update(consumed=True, evidence_domain="SYNTHETIC" if nonproduction else "PRODUCTION",
                        request=admitted.request,
                        request_identity=admitted.request_identity, core_identity=admitted.core_identity,
                        attempt_path=scope["parent"] + "/" + scope["attempt"])
        terminal["persistence"] = "CLAIM_UNVERIFIED"
        outer = operate("outer-claim", lambda: _claim(parent["fd"], scope["attempt"], owner), owner.issue_end)
        terminal.update(campaign="ATTEMPT_CREATED_NO_OBSERVATION", persistence="PARTIAL_OR_UNVERIFIED")
        store = operate("wrapper-store", lambda: _EvidenceStore(outer.fd, "wrapper"), owner.issue_end)
        operate("wrapper-request", lambda: _save(store, "request.json", {
            "request": admitted.request, "raw_base64": base64.b64encode(handle.request).decode("ascii"),
            "request_identity": admitted.request_identity, "core_identity": admitted.core_identity,
        }), owner.issue_end)
        operate("wrapper-start", lambda: _save(store, "start.json", {
            "started": owner.started, "deadline": owner.end, "attempt_path": terminal["attempt_path"],
            "clock_context": scope["clock"], "consumed": True, "no_retry": True,
        }), owner.issue_end)
        returned = _backend._collect_private(
            outer.fd, admitted.binding, admitted.endpoint, admitted.clients,
            admitted.provenance,
            inert_driver=_InertDriver(driver.rows) if admitted.provenance is _admission._SYNTHETIC else None,
            inherited_deadline=owner,
            evidence_namespace="backend")
        facts = _campaign_facts(returned, owner)
        terminal["backend"] = facts
        terminal["uncertainties"].extend(facts["uncertainties"])
        if sum(facts["issuance"]):
            terminal["campaign"] = "PARTIAL_CAMPAIGN"
        if "COMPLETION_UNKNOWN" in facts["uncertainties"]:
            can_close = False
            terminal["outstanding_resources"] = {
                "backend_operations": facts["operations"], "outer_fd": outer.fd, "wrapper_fd": store.fd,
                "backend_private_descriptors": "OWNERSHIP_UNRESOLVED", "owned_parent_fd": parent["fd"],
            }
            return terminal
        if facts["equal_two_passes"]:
            terminal["campaign"] = "TWO_COMPLETE_PASSES_NO_RELEVANT_DRIFT"
            decision = selection.select(
                returned.snapshot, admitted.request["network_uuid"], admitted.request["fresh_uuid"],
                now=time.monotonic(), clock_context="private-monotonic")
            if decision["status"] == "SELECTION_INPUT_REQUIRED":
                decision["status"] = "PROSPECTIVE_SELECTION_INPUT_REQUIRED"
            terminal["selection"] = decision
        operate("wrapper-backend", lambda: _save(store, "backend.json", facts))
        candidate = {key: value for key, value in terminal.items() if key != "backend"}
        candidate.update(finalization="PENDING", backend_identity=_hash(_canonical(facts)),
                         proposed_qualification=(
            "QUALIFIED_COLLISION_INVENTORY"
            if (terminal["selection"] or {}).get("status") == "PROSPECTIVE_SELECTION" else None))
        operate("wrapper-candidate", lambda: _save(store, "result-candidate.json", candidate))
        terminal["pending_candidate_verified"] = True
        terminal["wrapper_metadata_bytes"] = sum(row["bytes"] for row in store.inventory.values())
        manifest = operate("wrapper-manifest", lambda: store.finalize(_NAMES))
        terminal["wrapper_manifest"] = manifest
        terminal["wrapper_metadata_bytes"] += manifest["bytes"]
        terminal["persistence"] = "MANIFEST_VERIFIED_CLOSE_PENDING"
    except (ValueError, OSError, TypeError, AttributeError, RecursionError, _OperationRefused) as error:
        record(error)
    finally:
        def close_parent():
            os.close(parent["fd"])
            parent["fd"] = None

        if can_close and store is not None and terminal["wrapper_manifest"] is None:
            terminal["wrapper_metadata_bytes"] = sum(row["bytes"] for row in store.inventory.values())
        close_operations = (
            ("wrapper-close", None if store is None else store.__exit__),
            ("outer-close", None if outer is None else outer.__exit__),
            ("parent-close", None if parent["fd"] is None else close_parent),
        )
        for name, close_operation in close_operations:
            if can_close and close_operation is not None:
                try:
                    operate(name, close_operation)
                except _OperationRefused as error:
                    record(error)
                    can_close = False
                    terminal["persistence"] = "CLOSE_UNVERIFIED"
                    terminal["outstanding_resources"] = {
                        "operation": name, "worker": error.record["worker"],
                        "owned_parent_fd": parent["fd"],
                        "wrapper_fd": None if store is None else store.fd,
                        "outer_fd": None if outer is None else outer.fd,
                    }
        terminal["finished"] = time.monotonic()
        if terminal["finished"] >= owner.end:
            terminal["lifetime"] = "EXPIRED"
        if terminal["persistence"] == "MANIFEST_VERIFIED_CLOSE_PENDING" and can_close:
            terminal["persistence"] = "FINAL_MANIFEST_VERIFIED"
        if terminal["persistence"] not in ("NOT_CREATED", "FINAL_MANIFEST_VERIFIED"):
            terminal["uncertainties"].append("PERSISTENCE_OR_READBACK_UNCERTAIN")
        terminal["uncertainties"] = sorted(set(terminal["uncertainties"]))
        if terminal["persistence"] not in ("NOT_CREATED", "FINAL_MANIFEST_VERIFIED"):
            terminal["terminal_return_storage"] = "UNSAVED_OR_UNKNOWN_CALLER_RECEIPT_REQUIRED"
        if (terminal["lifetime"] == "TIMELY" and terminal["persistence"] == "FINAL_MANIFEST_VERIFIED"
                and not terminal["uncertainties"]
                and (terminal["selection"] or {}).get("status") == "PROSPECTIVE_SELECTION"):
            terminal["qualification"] = "QUALIFIED_COLLISION_INVENTORY"
    return terminal
