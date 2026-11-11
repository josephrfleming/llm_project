#!/usr/bin/env python3
"""Phase 13C paired reference: reviewed preparation candidate, NOT live-approved.

The command-line entry point only offers --help and --inspect. It deliberately
refuses the old FIFO-run invocation: a reviewed collector controller and an
actual-session Tracee clock mapping are not yet supplied. Do not remove this gate
or use the old shell runbook to bypass it.

The internal reference engine is tested using simulated processes/reads/clocks.
It does not launch Tracee. A future controller must supply a live SessionGuard,
share the ByteBudget with all sensor/log writers, and use one bounded capture.
Frozen C helper and reference_openat_v1.py are reused, not edited or self-tested.

Trust assumptions: trusted invoking-user processes, kernel, libc and Python
standard library. Hash linkage is not authentication. No protection is claimed
against a malicious process with the same UID, root, or a compromised kernel.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import selectors
import stat
import subprocess
import time
import uuid
from typing import Callable

CLASS = "LIVE_SOURCE_REFERENCE_FEASIBILITY_V1"
REVIEW_STATUS = "OFFLINE_REVIEW_CANDIDATE_LIVE_ENTRYPOINT_DISABLED"
MAX_RECEIPT = 8192
# One extra byte detects overflow without consuming an unbounded stream. It is
# retained as diagnostic evidence, never accepted as a valid receipt.
MAX_RECEIVED_DIAGNOSTIC = MAX_RECEIPT + 1
MAX_SESSION_SECONDS = 180.0
ATTEMPT_SECONDS = 15.0
MAX_EVIDENCE_BYTES = 10 * 1024 * 1024
MAX_EXPANDED_BYTES = 100 * 1024 * 1024
MAX_RECORD_BYTES = 1024 * 1024
EXPECTED_HELPER_SOURCE_SHA256 = "6f7cb05c3d2cb210043982b38890fbae3fe7e4c75baf8dd9559f48fb3f5b099e"
EXPECTED_REFERENCE_MODULE_SHA256 = "877165600a1eabe2984364b2de445e39dbc8509a8cd5195728df892541bd483c"
EXPECTED_UBUNTU_HELPER_SHA256 = "af5b35a2e86f33b09568bf18661949740b4e977177427597e27bb30fa10ba519"
EXPECTED_FLAGS = 655360
EXPECTED_INTERFACE = "libc syscall(SYS_openat, dirfd, target, flags, 0)"


class BoundaryStop(RuntimeError):
    """Fail closed: do not release another syscall or start a replacement."""


class PersistenceFailure(RuntimeError):
    """Evidence write/durability failed; never report a successful capture."""


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def strict_json(raw: bytes):
    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                raise ValueError("duplicate JSON key")
            out[key] = value
        return out

    def bad_constant(value):
        raise ValueError("non-finite JSON constant: " + value)

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad_constant)


def integer(value, low=0, high=2**63 - 1) -> bool:
    return type(value) is int and low <= value <= high


def read_regular(path: Path, maximum: int) -> bytes:
    """Read one bounded nonsymlink regular-file snapshot; never execute it."""
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size > maximum:
            raise ValueError("not a bounded regular file: " + str(path))
        chunks, size = [], 0
        while True:
            chunk = os.read(fd, min(65536, maximum + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
            if size > maximum:
                raise ValueError("file grew beyond bound")
        after = os.fstat(fd)
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("file changed during inspection")
        return b"".join(chunks)
    finally:
        os.close(fd)


def load_reference_module(path: Path) -> dict:
    """Verify using stdlib hashlib BEFORE executing the exact verified bytes.

    No second path read occurs between the hash check and compile/exec. The
    frozen module has function definitions and stdlib imports; this does not
    call build_helper(), run_selftest(), or launch a helper.
    """
    raw = read_regular(path, MAX_RECORD_BYTES)
    if digest(raw) != EXPECTED_REFERENCE_MODULE_SHA256:
        raise ValueError("reference module hash mismatch; NOT executed")
    namespace = {"__name__": "_efs_frozen_reference", "__file__": str(path),
                 "__package__": None, "__builtins__": __builtins__}
    exec(compile(raw, str(path), "exec"), namespace)
    required = ("process_scope", "validate_receipt", "investigator_binding", "_unprivileged")
    if any(not callable(namespace.get(name)) for name in required):
        raise ValueError("frozen reference interface unavailable")
    if type(namespace.get("FLAGS")) is not int or namespace["FLAGS"] != EXPECTED_FLAGS:
        raise ValueError("unsupported native flag profile")
    return namespace


def read_build_manifest(path: Path) -> dict:
    build = strict_json(read_regular(path, MAX_RECORD_BYTES))
    keys = {"source_sha256", "binary_sha256", "compiler", "command",
            "architecture", "libc", "interface"}
    if type(build) is not dict or set(build) != keys:
        raise ValueError("unexpected build-manifest schema")
    if build["source_sha256"] != EXPECTED_HELPER_SOURCE_SHA256:
        raise ValueError("helper source pin mismatch")
    if build["binary_sha256"] != EXPECTED_UBUNTU_HELPER_SHA256:
        raise ValueError("Ubuntu helper binary pin mismatch")
    if build["architecture"] != "x86_64" or build["interface"] != EXPECTED_INTERFACE:
        raise ValueError("unsupported build interface")
    if not isinstance(build["compiler"], str) or not build["compiler"]:
        raise ValueError("compiler identity missing")
    if (type(build["command"]) is not list or not build["command"] or
            any(not isinstance(x, str) for x in build["command"])):
        raise ValueError("compiler command missing")
    if (type(build["libc"]) is not list or len(build["libc"]) != 2 or
            any(not isinstance(x, str) or not x for x in build["libc"])):
        raise ValueError("libc identity missing")
    return build


@dataclass
class ByteBudget:
    """Shared write-admission budget, not a polling claim about disk usage.

    The future controller MUST use this same budget for sensor/log writes.
    Charge physical copies separately. Failed writes keep their conservative
    reservation; the counter is charged bytes, not proven durable bytes.
    """
    evidence_limit: int = MAX_EVIDENCE_BYTES
    expanded_limit: int = MAX_EXPANDED_BYTES
    evidence_charged: int = 0
    expanded_charged: int = 0

    def __post_init__(self):
        if (not integer(self.evidence_limit, 1, MAX_EVIDENCE_BYTES) or
                not integer(self.expanded_limit, 1, MAX_EXPANDED_BYTES) or
                not integer(self.evidence_charged, 0, self.evidence_limit) or
                not integer(self.expanded_charged, 0, self.expanded_limit)):
            raise ValueError("budget exceeds the frozen limits or has invalid counters")

    def charge(self, size: int, *, evidence=True) -> None:
        if not integer(size):
            raise ValueError("invalid write size")
        if self.expanded_charged + size > self.expanded_limit:
            raise BoundaryStop("expanded-byte budget exhausted")
        if evidence and self.evidence_charged + size > self.evidence_limit:
            raise BoundaryStop("evidence-byte budget exhausted")
        self.expanded_charged += size
        if evidence:
            self.evidence_charged += size


@dataclass
class SessionGuard:
    """Dependency of the engine; NOT a collector controller or calibration.

    now() must use a suspend-inclusive clock (CLOCK_BOOTTIME in a real guest).
    check_external(stage) must fail on cancellation, collector exit/restart,
    stale readiness, instrumentation/loss/scope/budget failures, or unknown
    actual-session clock mapping. A callback returning successfully is only a
    controller assertion, not independent verification of those conditions.
    """
    start: float
    deadline: float
    expected_scope: dict
    now: Callable[[], float]
    check_external: Callable[[str], None]
    attempts: int = 0
    processes_started: int = 0
    release_writes_delivered: int = 0
    reserved_ids: set[str] = field(default_factory=set)

    def __post_init__(self):
        if (not math.isfinite(self.start) or not math.isfinite(self.deadline) or
                not 0 < self.deadline - self.start <= MAX_SESSION_SECONDS):
            raise ValueError("invalid common session deadline")

    def check(self, stage: str, deadline: float | None = None) -> None:
        limit = self.deadline if deadline is None else min(self.deadline, deadline)
        current = self.now()
        if not math.isfinite(current) or current < self.start or current >= limit:
            raise BoundaryStop("session/attempt clock or deadline violated")
        if self.check_external(stage) is not None:
            raise BoundaryStop("invalid external guard response")
        # Guard evaluation can itself consume time; reject expired/stopped time
        # immediately after it returns, not just on the next I/O iteration.
        current = self.now()
        if not math.isfinite(current) or current < self.start or current >= limit:
            raise BoundaryStop("deadline/clock violated during external guard check")

    def begin(self, run_id: str) -> tuple[int, float]:
        self.check("before_helper_launch")
        if self.attempts >= 2:
            raise BoundaryStop("two-attempt limit reached; no retry")
        if re.fullmatch("[0-9a-f]{32}", run_id) is None or run_id in self.reserved_ids:
            raise BoundaryStop("invalid/reused neutral run ID; no retry")
        self.reserved_ids.add(run_id)
        self.attempts += 1
        return self.attempts, min(self.deadline, self.now() + ATTEMPT_SECONDS)


class Store:
    """New private output tree; no overwrite, symlink following or deletion."""
    def __init__(self, root: Path, budget: ByteBudget):
        self.root = root.absolute()
        self.budget = budget
        self.root.mkdir(mode=0o700)  # Existing path, including symlink: refuse.
        self._check_dir(self.root)

    @staticmethod
    def _check_dir(path: Path) -> None:
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or
                stat.S_IMODE(info.st_mode) != 0o700):
            raise PersistenceFailure("owned nonsymlink 0700 directory required")

    def path(self, relative: str) -> Path:
        rel = Path(relative)
        if rel.is_absolute() or not rel.parts or any(p in ("..", ".") for p in rel.parts):
            raise ValueError("invalid artifact path")
        current = self.root
        self._check_dir(current)
        for name in rel.parts[:-1]:
            current = current / name
            try:
                current.mkdir(mode=0o700)
            except FileExistsError:
                pass
            self._check_dir(current)
        return self.root / rel

    def new_stream(self, relative: str):
        try:
            fd = os.open(self.path(relative), os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            return os.fdopen(fd, "wb", buffering=0)
        except OSError as error:
            raise PersistenceFailure("new artifact open failed") from error

    def append(self, stream, data: bytes) -> None:
        self.budget.charge(len(data))
        try:
            remaining = memoryview(data)
            while remaining:
                count = stream.write(remaining)
                if count is None or count <= 0:
                    raise OSError("short artifact write")
                remaining = remaining[count:]
            os.fsync(stream.fileno())
        except OSError as error:
            raise PersistenceFailure("artifact write/fsync failed") from error

    def write(self, relative: str, data: bytes) -> None:
        if len(data) > MAX_RECORD_BYTES:
            raise BoundaryStop("artifact record exceeds 1 MiB")
        with self.new_stream(relative) as stream:
            self.append(stream, data)

    def json(self, relative: str, value) -> None:
        self.write(relative, canonical(value) + b"\n")


class SystemIO:
    """Reference-only OS adapter. CLI never constructs/uses it in this revision."""
    @staticmethod
    def pipe():
        return os.pipe()

    @staticmethod
    def close(fd):
        os.close(fd)

    def __init__(self, guard: SessionGuard):
        self.guard = guard

    def spawn(self, binary: Path, run_id: str, control: int, receipt: int):
        # Recheck the independently pinned guest binary before EVERY invocation.
        if digest(read_regular(binary, 2 * 1024 * 1024)) != EXPECTED_UBUNTU_HELPER_SHA256:
            raise BoundaryStop("helper binary pin changed")
        self.guard.check("after_binary_hash_before_exec")
        return subprocess.Popen([str(binary), run_id, str(control), str(receipt)],
                                pass_fds=(control, receipt), close_fds=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                env={"PATH": os.defpath, "LANG": "C"})

    @staticmethod
    def readable(fd, seconds):
        with selectors.DefaultSelector() as selector:
            selector.register(fd, selectors.EVENT_READ)
            return bool(selector.select(seconds))

    @staticmethod
    def read(fd, size):
        return os.read(fd, size)

    @staticmethod
    def write(fd, data):
        return os.write(fd, data)


class ReceiptReader:
    """One shared buffer/journal across ready, result, cleanup and ALL failures."""
    def __init__(self, fd, io, guard: SessionGuard, deadline: float, sink):
        self.fd, self.io, self.guard, self.deadline, self.sink = fd, io, guard, deadline, sink
        self.raw = bytearray()
        self.eof = False

    def chunk(self) -> bytes:
        while True:
            self.guard.check("receipt_wait", self.deadline)
            remaining = min(self.deadline, self.guard.deadline) - self.guard.now()
            if self.io.readable(self.fd, min(0.05, remaining)):
                break
        self.guard.check("before_receipt_read", self.deadline)
        room = MAX_RECEIVED_DIAGNOSTIC - len(self.raw)
        if room <= 0:
            raise BoundaryStop("receipt byte bound exhausted")
        data = self.io.read(self.fd, min(4096, room))
        if not data:
            self.eof = True
            return b""
        # Preserve in caller-owned memory BEFORE validation/journal failures.
        self.raw.extend(data)
        self.sink(data)
        if len(self.raw) > MAX_RECEIPT:
            raise BoundaryStop("receipt exceeds 8192 bytes; overflow sentinel retained")
        return data

    def ready(self) -> dict:
        while b"\n" not in self.raw:
            if not self.chunk():
                raise ValueError("EOF before ready")
        first, tail = bytes(self.raw).split(b"\n", 1)
        if tail:
            raise ValueError("unsolicited bytes before G release")
        value = strict_json(first)
        if type(value) is not dict or value.get("kind") != "ready":
            raise ValueError("first receipt frame is not a ready object")
        return value

    def finish(self) -> bytes:
        while not self.eof:
            self.chunk()
        return bytes(self.raw)


def validate_ready(ready: dict, run_id: str, pid: int) -> None:
    keys = {"kind", "run_id", "ordinal", "pid", "tid", "operation", "dirfd", "pathname",
            "flags", "mode", "syscall_number", "workspace", "directory_device",
            "directory_inode", "source_sha256"}
    if type(ready) is not dict or set(ready) != keys:
        raise ValueError("unexpected ready schema")
    expected = {"kind": "ready", "run_id": run_id, "operation": "openat",
                "pathname": "target", "source_sha256": EXPECTED_HELPER_SOURCE_SHA256}
    if any(type(ready[k]) is not str or ready[k] != v for k, v in expected.items()):
        raise ValueError("ready identity mismatch")
    for key, val in (("ordinal", 1), ("pid", pid), ("tid", pid), ("flags", EXPECTED_FLAGS),
                     ("mode", 0), ("syscall_number", 257)):
        if type(ready[key]) is not int or ready[key] != val:
            raise ValueError("invalid typed ready field: " + key)
    for key, lo, hi in (("dirfd", 3, 2**31-1), ("directory_device", 0, 2**63-1),
                        ("directory_inode", 1, 2**63-1)):
        if not integer(ready[key], lo, hi):
            raise ValueError("invalid ready integer: " + key)
    if (type(ready["workspace"]) is not str or
            re.fullmatch(r"/tmp/efs-openat-[A-Za-z0-9]{6}", ready["workspace"]) is None):
        raise ValueError("invalid helper workspace")


def validate_scope(scope: dict, pid: int, expected: dict) -> None:
    if (type(scope) is not dict or type(scope.get("pid_in_supervisor_namespace")) is not int or
            scope.get("pid_in_supervisor_namespace") != pid):
        raise ValueError("scope PID mismatch")
    for key in ("boot_id", "pid_namespace", "mount_namespace"):
        if key not in expected or scope.get(key) != expected[key]:
            raise ValueError("scope mismatch: " + key)
    if not integer(scope.get("starttime_ticks"), 1) or not integer(scope.get("clock_ticks_per_second"), 1):
        raise ValueError("missing typed process start/tick frequency")
    if scope["clock_ticks_per_second"] != expected.get("clock_ticks_per_second"):
        raise ValueError("process tick frequency differs from the session baseline")
    nspid = scope.get("nspid")
    if type(nspid) is not list or len(nspid) != 1 or type(nspid[0]) is not int or nspid != [pid]:
        raise ValueError("same-host PID placement not established")


def precall_projection(ready: dict, scope: dict) -> dict:
    # No pair order/quota, condition, workspace, directory metadata, receipt
    # hashes, or returned FD enters investigator material. Original ready bytes
    # and full scope remain in evaluator custody.
    result = {k: ready[k] for k in ("run_id", "ordinal", "pid", "tid", "operation",
                                   "dirfd", "pathname", "flags", "mode")}
    result.update({k: scope[k] for k in ("boot_id", "starttime_ticks", "clock_ticks_per_second",
                                       "pid_namespace", "mount_namespace", "nspid")})
    return result


def binding_projection(validated: dict, scope: dict, ref: dict) -> dict:
    binding = ref["investigator_binding"](validated, scope)
    # Keep the frozen outcome-free projection; add explicit namespace placement.
    binding["mount_namespace"] = scope["mount_namespace"]
    binding["nspid"] = scope["nspid"]
    return binding


def finalize_process(process) -> dict:
    """Bound each wait; never claim a SIGKILL request proves termination/cleanup."""
    status = {"helper_exit_code": None, "forced_termination_requested": False,
              "termination_confirmed": process is None, "termination_error": None}
    if process is None:
        return status
    try:
        if process.poll() is None:
            try:
                process.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                status["forced_termination_requested"] = True
                process.kill()
                try:
                    process.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    status["termination_error"] = "still_alive_or_unreaped_after_kill"
        status["helper_exit_code"] = process.poll()
        status["termination_confirmed"] = status["helper_exit_code"] is not None
    except OSError as error:
        status["termination_error"] = type(error).__name__ + ": " + str(error)
    return status


def run_one(*, binary: Path, build: dict, ref: dict, store: Store, guard: SessionGuard,
            io, condition: str, run_id: str) -> dict:
    """Exactly one launch attempt; guarded preparation/release; no retries."""
    ref["_unprivileged"]()
    if condition not in ("present", "absent"):
        raise ValueError("unsupported evaluator preparation")
    attempt, deadline = guard.begin(run_id)
    base = "evaluator/" + run_id
    store.json(base + "/attempt.json", {"measurement_class": CLASS, "run_id": run_id,
               "session_attempt": attempt, "helper_ordinal": 1, "intended_condition": condition,
               "state": "LAUNCH_ATTEMPT_PLANNED"})
    journal = store.new_stream(base + "/receipt.raw.jsonl")
    fds, process, reader, scope, validated = set(), None, None, None, None
    reason, release, launch_attempted = None, "NOT_SENT", False
    fatal, final = None, None
    try:
        cr, cw = io.pipe(); fds.update((cr, cw))
        rr, rw = io.pipe(); fds.update((rr, rw))
        guard.check("immediately_before_spawn", deadline)
        launch_attempted = True
        process = io.spawn(binary, run_id, cr, rw)
        guard.processes_started += 1
        store.json(base + "/launch.json", {"run_id": run_id, "helper_pid": process.pid,
                   "state": "HELPER_STARTED_NO_G_SENT"})
        io.close(cr); fds.remove(cr)
        io.close(rw); fds.remove(rw)
        reader = ReceiptReader(rr, io, guard, deadline, lambda data: store.append(journal, data))
        guard.check("before_preparation", deadline)
        if io.write(cw, b"P" if condition == "present" else b"A") != 1:
            raise OSError("preparation byte write did not complete")
        ready = reader.ready()
        validate_ready(ready, run_id, process.pid)
        scope = ref["process_scope"](process.pid)
        validate_scope(scope, process.pid, guard.expected_scope)
        store.json(base + "/precall_custody.json", {"ready": ready, "scope": scope})
        store.json("binding/" + run_id + "/precall_scope.json", precall_projection(ready, scope))
        guard.check("immediately_before_G", deadline)
        if process.poll() is not None:
            raise BoundaryStop("helper exited before release")
        release = "WRITE_ATTEMPTED_DELIVERY_UNKNOWN"
        if io.write(cw, b"G") != 1:
            raise OSError("release byte write did not complete")
        release = "DELIVERED_NOT_PROOF_OF_EXECUTION"
        guard.release_writes_delivered += 1
        io.close(cw); fds.remove(cw)
        raw = reader.finish()
        guard.check("before_helper_wait", deadline)
        process.wait(timeout=max(0.001, min(deadline, guard.deadline) - guard.now()))
        if process.returncode != 0:
            raise ValueError("nonzero helper exit; outcome requires complete receipt")
        # Uses the unchanged validator; never a sensor/condition-derived verdict.
        validated = ref["validate_receipt"](raw, run_id=run_id, expected_pid=process.pid,
                                           source_sha256=build["source_sha256"])
    except (Exception, KeyboardInterrupt) as error:
        reason = type(error).__name__ + ": " + str(error)
        if isinstance(error, PersistenceFailure):
            fatal = error
    finally:
        # Close control and receipt ends; SIGPIPE is ignored by the pinned C
        # helper, allowing its safe cleanup path even after receipt loss.
        for fd in tuple(fds):
            try:
                io.close(fd)
            except OSError:
                pass
        final = finalize_process(process)
        try:
            journal.close()
        except OSError as error:
            fatal = PersistenceFailure("receipt close failed: " + str(error))
    raw = bytes(reader.raw) if reader is not None else b""
    if fatal is not None:
        # Existing files, including any durable prefix, remain untouched. Disk
        # failure is not converted into an apparent complete/valid reference.
        fatal.received_receipt = raw
        fatal.helper_final_status = final
        raise fatal
    if not final["termination_confirmed"]:
        reason = reason or "helper termination unconfirmed"
    complete = validated is not None and reason is None and final["termination_confirmed"]
    envelope = {"measurement_class": CLASS, "run_id": run_id, "session_attempt": attempt,
                "helper_ordinal": 1, "intended_condition": condition,
                "launch_attempted": launch_attempted, "helper_launched": process is not None,
                "helper_pid": process.pid if process is not None else None,
                "release_status": release, **final, "scope": scope, "build": build,
                "receipt_completeness": "COMPLETE" if complete else "INCOMPLETE_OR_INVALID",
                "reference_verdict": ("TRUE" if validated["reference_nonnegative"] else "FALSE")
                                     if complete else "UNKNOWN",
                "confirmed_measured_calls": 1 if complete else None,
                "reason": reason, "raw_receipt_sha256": digest(raw),
                "raw_receipt_bytes": len(raw), "receipt_eof": reader.eof if reader else False,
                "validated": validated if complete else None,
                "live_binding": "NOT_TESTED", "cleanup_verified": complete}
    store.json(base + "/evaluator.json", envelope)
    store.write(base + "/evaluator.sha256", (digest(canonical(envelope)) + "\n").encode())
    if complete:
        store.json("binding/" + run_id + "/binding.json", binding_projection(validated, scope, ref))
    return envelope


def run_pair(*, binary: Path, build: dict, ref: dict, store: Store, guard: SessionGuard,
             io, run_id_factory=lambda: uuid.uuid4().hex, choose_order=secrets.randbelow) -> dict:
    """Reference engine only; internal API requires a reviewed external guard.

    No retries, no second session, no selection by intended/observed outcome.
    All summary/assignment information stays evaluator-only. Exceptions from
    persistence or unconfirmed controller state stop the caller; no success exit.
    """
    ref["_unprivileged"]()
    if guard.attempts != 0:
        raise BoundaryStop("a session guard cannot be reused")
    guard.check("before_pair")
    conditions = ["present", "absent"]
    if choose_order(2):
        conditions.reverse()
    store.json("evaluator/session_private.json", {"measurement_class": CLASS,
               "condition_order": conditions, "attempt_limit": 2, "retry_policy": "NONE"})
    results, stop_reason = [], None
    try:
        for condition in conditions:
            result = run_one(binary=binary, build=build, ref=ref, store=store, guard=guard,
                             io=io, condition=condition, run_id=run_id_factory())
            results.append(result)
            if result["receipt_completeness"] != "COMPLETE":
                stop_reason = "incomplete_reference_no_retry"
                break
    except (BoundaryStop, KeyboardInterrupt) as error:
        stop_reason = type(error).__name__ + ": " + str(error)
    complete = len(results) == 2 and all(r["receipt_completeness"] == "COMPLETE" for r in results)
    summary = {"measurement_class": CLASS, "run_ids": [r["run_id"] for r in results],
               "attempts_reserved": guard.attempts, "helper_processes_started": guard.processes_started,
               "release_writes_delivered": guard.release_writes_delivered, "retry_count": 0,
               "complete_reference_count": sum(r["receipt_completeness"] == "COMPLETE" for r in results),
               "status": "TWO_COMPLETE_REFERENCE_RECEIPTS" if complete else "INCOMPLETE_NO_RETRY",
               "stop_reason": stop_reason, "suggested_exit_status": 0 if complete else 2,
               "source_reference_pairs_verified": 0, "pair_feasibility": "NOT_EVALUATED",
               "source_clock_error_bound_ns": None}
    store.json("evaluator/session_result.json", summary)
    return summary


def inspect_inputs(helper: Path, build_path: Path, module: Path) -> dict:
    """Read/hash only. Does not execute the module, binary, or a FIFO barrier."""
    build = read_build_manifest(build_path)
    if digest(read_regular(helper, 2 * 1024 * 1024)) != EXPECTED_UBUNTU_HELPER_SHA256:
        raise ValueError("helper binary hash mismatch")
    if digest(read_regular(module, MAX_RECORD_BYTES)) != EXPECTED_REFERENCE_MODULE_SHA256:
        raise ValueError("reference module hash mismatch")
    return {"status": REVIEW_STATUS, "helper_binary_sha256": build["binary_sha256"],
            "helper_source_sha256": build["source_sha256"],
            "reference_module_sha256": EXPECTED_REFERENCE_MODULE_SHA256,
            "collector_started": False, "helper_launched": False,
            "remaining_gates": ["bounded_collector_controller_integration",
                                "pinned_collector_clock_mapping", "measurement_authorization"]}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Phase 13C PREPARATION-ONLY reviewed candidate")
    parser.add_argument("--inspect", action="store_true", help="read/hash inputs; never launch a helper")
    parser.add_argument("--helper", type=Path)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--reference-module", type=Path)
    # Accept old option spellings only to produce an explicit safe diagnostic.
    parser.add_argument("--output", type=Path, help="legacy run option; live mode is disabled")
    parser.add_argument("--session-release-fifo", type=Path, help="legacy run option; no FIFO is created")
    args = parser.parse_args(argv)
    if not args.inspect:
        parser.error("LIVE_COLLECTION_BLOCKED: collector/controller and clock gates remain unresolved; "
                     "this review candidate cannot run the pair")
    if any(p is None for p in (args.helper, args.build, args.reference_module)):
        parser.error("--inspect requires --helper, --build and --reference-module")
    if args.output is not None or args.session_release_fifo is not None:
        parser.error("--inspect does not accept output/FIFO options")
    try:
        print(json.dumps(inspect_inputs(args.helper, args.build, args.reference_module), indent=2))
    except (OSError, ValueError) as error:
        parser.exit(2, "INPUT_INSPECTION_FAILED: " + str(error) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
