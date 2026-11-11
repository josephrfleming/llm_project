#!/usr/bin/env python3
"""Phase 13C bounded Tracee/reference controller V2 (clock-baseline barrier).

This controller is designed for ONE isolated live session. It owns collector
startup/shutdown, a calibration-only openat, clock mapping, sensor custody, and
outcome-blind binding. It delegates the two frozen reference attempts to the
reviewed paired_reference_v1 reference engine.

Nothing runs unless --run is explicitly supplied. --inspect and --plan are
read-only/preparation modes.

The live sequence is intentionally:
  1. verify frozen inputs and current guest baseline;
  2. establish one common suspend-inclusive session deadline and byte budget;
  3. start a continuous clock monitor and require a baseline-ready barrier;
  4. only after that barrier, start exactly one pinned Tracee v0.24.1 capture;
  5. wait for Tracee's ready callback;
  6. perform ONE calibration-only openat using a unique pathname;
  7. require a unique calibration sensor event and a non-empty intersection of
     external epoch/boottime, event-entry, and thread-start clock-offset bounds;
  8. only then run the two-attempt reference engine, with no retries;
  9. stop the same collector; parse/hash authoritative sensor bytes;
 10. bind each complete reference to sensor candidates WITHOUT returnValue;
 11. freeze source locators; outcome comparison remains a later evaluator step.

The calibration openat is required time/identity context, not a research outcome,
not one of the two native helper invocations, and its returnValue is never used
for selection or clock calibration.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import errno
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import selectors
import signal
import stat
import subprocess
import sys
import threading
import time
import types
import uuid
from typing import Callable

CONTROLLER_CLASS = "PHASE13C_BOUNDED_COLLECTION_CONTROLLER_V3_TTY_SUDO"
EXPECTED_SUPERVISOR_SHA256 = "178426ccc9264fcb9380607bc6b7b298b28d68ce57d3aa262b1a248aa6041f39"
EXPECTED_TRACEE_SHA256 = "23d14028d6112c303e42695da5ab9f2fec45745f691e68e9f08d915bb2b19475"
EXPECTED_TRACEE_VERSION = "v0.24.1"
EXPECTED_HELPER_SHA256 = "af5b35a2e86f33b09568bf18661949740b4e977177427597e27bb30fa10ba519"
EXPECTED_REFERENCE_SHA256 = "877165600a1eabe2984364b2de445e39dbc8509a8cd5195728df892541bd483c"
EXPECTED_HELPER_SOURCE_SHA256 = "6f7cb05c3d2cb210043982b38890fbae3fe7e4c75baf8dd9559f48fb3f5b099e"
EXPECTED_HELPER_INTERFACE = "libc syscall(SYS_openat, dirfd, target, flags, 0)"
EXPECTED_FLAGS = 655360
EXPECTED_MODE = 0
MAX_SESSION_SECONDS = 60.0
READY_SECONDS = 20.0
CALIBRATION_SECONDS = 8.0
DRAIN_SECONDS = 0.5
CALIBRATION_SETTLE_SECONDS = 0.5
SHUTDOWN_SECONDS = 5.0
MAX_RECORD_BYTES = 1024 * 1024
# Linux kernel NTP MAXFREQ: 500000 ns/s (500 ppm). Used only to expand the
# sampled external epoch-minus-boottime envelope across the largest sampling gap.
MAX_CONTINUOUS_OFFSET_RATE_NS_PER_SEC = 500_000
CLOCK_SAMPLE_SLEEP = 0.002
CLOCK_BASELINE_SECONDS = 2.0


class ControllerStop(RuntimeError):
    pass


class PersistenceFailure(RuntimeError):
    pass


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def strict_json(raw: bytes):
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise ValueError("duplicate JSON key")
            out[k] = v
        return out

    def bad(value):
        raise ValueError("non-finite JSON constant: " + value)

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)


def integer(value, low=0, high=2**63 - 1) -> bool:
    return type(value) is int and low <= value <= high


def read_regular(path: Path, maximum: int) -> bytes:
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


def load_supervisor(path: Path) -> dict:
    """Verify, register, then execute the reviewed supervisor module.

    dataclasses resolves annotation types through sys.modules while decorating
    classes.  Executing verified source in an unregistered synthetic globals
    dict therefore fails on Python 3.14 with a NoneType.__dict__ error.  Register
    a real ModuleType before exec and retain it for the controller lifetime.
    """
    raw = read_regular(path, MAX_RECORD_BYTES)
    if digest(raw) != EXPECTED_SUPERVISOR_SHA256:
        raise ValueError("reviewed supervisor hash mismatch; NOT executed")

    resolved = str(path.resolve())
    module_name = (
        "_efs_paired_reference_"
        + EXPECTED_SUPERVISOR_SHA256[:16]
        + "_"
        + digest(resolved.encode("utf-8"))[:12]
    )
    existing = sys.modules.get(module_name)
    if existing is not None:
        if getattr(existing, "__efs_source_sha256__", None) != EXPECTED_SUPERVISOR_SHA256:
            raise ValueError("reviewed supervisor module-name collision")
        ns = existing.__dict__
    else:
        module = types.ModuleType(module_name)
        module.__file__ = resolved
        module.__package__ = None
        module.__dict__["__efs_source_sha256__"] = EXPECTED_SUPERVISOR_SHA256
        sys.modules[module_name] = module
        try:
            exec(compile(raw, resolved, "exec"), module.__dict__)
        except BaseException:
            sys.modules.pop(module_name, None)
            raise
        ns = module.__dict__

    required = ("ByteBudget", "SessionGuard", "Store", "SystemIO", "run_pair",
                "load_reference_module", "read_build_manifest", "BoundaryStop",
                "PersistenceFailure")
    if any(name not in ns for name in required):
        raise ValueError("reviewed supervisor interface unavailable")
    return ns


def parse_ns_inode(value: str, prefix: str) -> int:
    m = re.fullmatch(re.escape(prefix) + r":\[(\d+)\]", value)
    if m is None:
        raise ValueError("invalid namespace identity: " + value)
    return int(m.group(1))


def current_scope() -> dict:
    status = Path("/proc/self/status").read_text()
    nspid_match = re.search(r"^NSpid:\s*(.+)$", status, re.M)
    nspid = [int(x) for x in nspid_match.group(1).split()] if nspid_match else None
    return {
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "pid_namespace": os.readlink("/proc/self/ns/pid"),
        "mount_namespace": os.readlink("/proc/self/ns/mnt"),
        "nspid": nspid,
        "clock_ticks_per_second": os.sysconf("SC_CLK_TCK"),
        "controller_pid": os.getpid(),
        "kernel_release": platform.release(),
        "architecture": platform.machine(),
    }


def require_kernel_boot_helper_baseline(kernel_release: str) -> None:
    # bpf_ktime_get_boot_ns is available for KPROBE from Linux 5.8 onward.
    m = re.match(r"^(\d+)\.(\d+)", kernel_release)
    if m is None:
        raise ControllerStop("kernel release not parseable for BOOTTIME helper gate")
    if (int(m.group(1)), int(m.group(2))) < (5, 8):
        raise ControllerStop("kernel predates bpf_ktime_get_boot_ns support")


class LockedBudget:
    """Thread-safe facade around the reviewed supervisor ByteBudget."""
    def __init__(self, budget):
        self.inner = budget
        self.lock = threading.Lock()

    def charge(self, size: int, *, evidence=True) -> None:
        with self.lock:
            self.inner.charge(size, evidence=evidence)

    @property
    def evidence_charged(self):
        with self.lock:
            return self.inner.evidence_charged

    @property
    def expanded_charged(self):
        with self.lock:
            return self.inner.expanded_charged


@dataclass(frozen=True)
class EventRecord:
    line_no: int
    offset: int
    length: int
    sha256: str
    raw: bytes
    event: dict


@dataclass(frozen=True)
class ProjectedRecord:
    """Outcome-free record presented to the final binder."""
    locator: dict
    event: dict


class ClockMonitor:
    """Monitor the Tracee cached clock mapping preconditions.

    The monitor samples REALTIME around CLOCK_BOOTTIME. A timerfd armed with
    TFD_TIMER_CANCEL_ON_SET detects discontinuous REALTIME changes. A second
    bracket compares CLOCK_BOOTTIME to CLOCK_MONOTONIC; all sampled intervals
    must retain a non-empty intersection, which detects an unaccounted suspend
    relationship change during the session.

    The initialization offset envelope is frozen at Tracee readiness and is
    expanded by Linux MAXFREQ * largest observed sample gap. The later
    calibration event must intersect this external envelope through both its
    syscall-entry bracket and its /proc start-tick interval before helper release.
    """
    def __init__(self):
        needed = ("timerfd_create", "timerfd_settime", "TFD_TIMER_ABSTIME",
                  "TFD_TIMER_CANCEL_ON_SET", "TFD_NONBLOCK")
        if any(not hasattr(os, name) for name in needed):
            raise ControllerStop("Python timerfd clock-step support unavailable")
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.error: str | None = None
        self.samples = 0
        self.offset_low: int | None = None
        self.offset_high: int | None = None
        self.suspend_low: int | None = None
        self.suspend_high: int | None = None
        self.last_boot_ns: int | None = None
        self.max_gap_ns = 0
        self.frozen: dict | None = None
        self.step_fd = os.timerfd_create(time.CLOCK_REALTIME, flags=os.TFD_NONBLOCK)
        os.timerfd_settime(
            self.step_fd,
            flags=os.TFD_TIMER_ABSTIME | os.TFD_TIMER_CANCEL_ON_SET,
            initial=time.time() + 3600.0,
            interval=0.0,
        )
        self.thread = threading.Thread(target=self._loop, name="efs-clock-monitor", daemon=True)

    def start(self):
        self.thread.start()

    def _check_step_fd(self):
        try:
            data = os.read(self.step_fd, 8)
            if data:
                raise ControllerStop("REALTIME timerfd fired during bounded session")
        except BlockingIOError:
            return
        except OSError as error:
            if error.errno == errno.ECANCELED:
                raise ControllerStop("discontinuous REALTIME change detected") from error
            raise

    def _sample_once(self):
        self._check_step_fd()
        r1 = time.clock_gettime_ns(time.CLOCK_REALTIME)
        b = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        r2 = time.clock_gettime_ns(time.CLOCK_REALTIME)
        m1 = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        b2 = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        m2 = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        off_lo, off_hi = r1 - b, r2 - b
        susp_lo, susp_hi = b2 - m2, b2 - m1
        if off_hi < off_lo or susp_hi < susp_lo:
            raise ControllerStop("clock bracket reversed")
        with self.lock:
            self.samples += 1
            if self.last_boot_ns is not None:
                self.max_gap_ns = max(self.max_gap_ns, b - self.last_boot_ns)
            self.last_boot_ns = b
            if self.frozen is None:
                self.offset_low = off_lo if self.offset_low is None else min(self.offset_low, off_lo)
                self.offset_high = off_hi if self.offset_high is None else max(self.offset_high, off_hi)
            self.suspend_low = susp_lo if self.suspend_low is None else max(self.suspend_low, susp_lo)
            self.suspend_high = susp_hi if self.suspend_high is None else min(self.suspend_high, susp_hi)
            if self.suspend_low > self.suspend_high:
                raise ControllerStop("BOOTTIME/MONOTONIC relation changed; suspend not safely bounded")

    def _loop(self):
        try:
            while not self.stop_event.is_set():
                self._sample_once()
                time.sleep(CLOCK_SAMPLE_SLEEP)
        except BaseException as error:
            with self.lock:
                self.error = type(error).__name__ + ": " + str(error)
            self.stop_event.set()

    def check(self):
        with self.lock:
            if self.error is not None:
                raise ControllerStop("clock monitor failed: " + self.error)
            if self.samples < 2:
                raise ControllerStop("insufficient clock samples")
            if self.suspend_low is None or self.suspend_low > self.suspend_high:
                raise ControllerStop("suspend relationship unavailable")
        self._check_step_fd()

    def wait_baseline(self, deadline_boottime: float, minimum_samples: int = 2) -> dict:
        """Wait for a usable pre-collector clock baseline.

        This barrier exists specifically so a newly started monitor cannot make
        collector startup fail merely because its background thread has not yet
        produced the second sample.  Failure here occurs before collector.start().
        """
        if type(minimum_samples) is not int or minimum_samples < 2:
            raise ValueError("minimum clock samples must be an integer >= 2")
        while True:
            self._check_step_fd()
            with self.lock:
                if self.error is not None:
                    raise ControllerStop("clock monitor failed: " + self.error)
                ready = (
                    self.samples >= minimum_samples
                    and self.offset_low is not None
                    and self.offset_high is not None
                    and self.suspend_low is not None
                    and self.suspend_high is not None
                    and self.suspend_low <= self.suspend_high
                )
                if ready:
                    return {
                        "status": "PRECOLLECTOR_CLOCK_BASELINE_READY",
                        "sample_count": self.samples,
                        "offset_low_ns": self.offset_low,
                        "offset_high_ns": self.offset_high,
                        "suspend_relation_intersection_ns": [self.suspend_low, self.suspend_high],
                        "max_sample_gap_ns": self.max_gap_ns,
                    }
            now = time.clock_gettime(time.CLOCK_BOOTTIME)
            if now >= deadline_boottime:
                raise ControllerStop("clock baseline timeout before collector start")
            self.stop_event.wait(timeout=min(CLOCK_SAMPLE_SLEEP, deadline_boottime - now))

    def freeze_initialization(self) -> dict:
        self.check()
        with self.lock:
            if self.offset_low is None or self.offset_high is None:
                raise ControllerStop("epoch/boottime mapping unavailable")
            gap = self.max_gap_ns
            expand = math.ceil(MAX_CONTINUOUS_OFFSET_RATE_NS_PER_SEC * (gap / 1e9))
            frozen = {
                "source": "external_REALTIME_BOOTTIME_brackets_before_Tracee_ready",
                "offset_low_ns": self.offset_low - expand,
                "offset_high_ns": self.offset_high + expand,
                "sample_count": self.samples,
                "max_sample_gap_ns": gap,
                "continuous_slew_expansion_ns": expand,
                "continuous_rate_bound_ns_per_s": MAX_CONTINUOUS_OFFSET_RATE_NS_PER_SEC,
                "realtime_discontinuous_step_detector": "timerfd_CANCEL_ON_SET",
                "suspend_relation_intersection_ns": [self.suspend_low, self.suspend_high],
            }
            self.frozen = frozen
            return dict(frozen)

    def stop(self):
        self.stop_event.set()
        self.thread.join(timeout=1.0)
        errors = []
        if self.thread.is_alive():
            errors.append("clock monitor thread did not stop")
        with self.lock:
            if self.error is not None:
                errors.append(self.error)
        try:
            self._check_step_fd()
        except BaseException as error:
            errors.append(type(error).__name__ + ": " + str(error))
        try:
            os.close(self.step_fd)
        except OSError as error:
            errors.append("timerfd close failed: " + str(error))
        if errors:
            raise ControllerStop("clock monitor finalization failed: " + "; ".join(errors))


def intersect_interval(*intervals: tuple[int, int]) -> tuple[int, int]:
    low = max(x[0] for x in intervals)
    high = min(x[1] for x in intervals)
    if low > high:
        raise ControllerStop("clock mapping intervals do not intersect")
    return low, high


def tick_start_interval(ticks: int, hz: int) -> tuple[int, int]:
    if not integer(ticks, 1) or not integer(hz, 1):
        raise ValueError("invalid tick identity")
    # /proc starttime is integer clock ticks; preserve a one-tick uncertainty.
    low = ticks * 1_000_000_000 // hz
    high = (ticks + 1) * 1_000_000_000 // hz
    return low, high


def calibrate_offset(*, external: dict, event: dict, calibration: dict) -> dict:
    """Outcome-blind actual-session Tracee clock calibration."""
    for key in ("timestamp", "threadStartTime", "hostProcessId", "hostThreadId",
                "pidNamespace", "mountNamespace"):
        if type(event.get(key)) is not int:
            raise ControllerStop("calibration event missing typed field: " + key)
    if event.get("eventName") != "openat":
        raise ControllerStop("calibration event is not openat")
    if event["hostProcessId"] != calibration["pid"] or event["hostThreadId"] != calibration["pid"]:
        raise ControllerStop("calibration process identity mismatch")
    if event["pidNamespace"] != calibration["pid_namespace_inode"]:
        raise ControllerStop("calibration pid namespace mismatch")
    if event["mountNamespace"] != calibration["mount_namespace_inode"]:
        raise ControllerStop("calibration mount namespace mismatch")
    args = event_args(event)
    expected_args = {
        "dirfd": ("int32", -100),
        "pathname": ("string", calibration["pathname"]),
        "flags": ("int32", EXPECTED_FLAGS),
        "mode": ("uint16", 0),
    }
    if args != expected_args:
        raise ControllerStop("calibration openat arguments mismatch")

    # The collector's cached offset is verified from two independent bindings
    # to the SAME calibration task: the syscall-entry BOOTTIME bracket and the
    # /proc tick-quantized task-start interval. Both sensor fields are converted
    # with Tracee's cached BootToEpochNS offset in the pinned event pipeline.
    entry_i = (event["timestamp"] - calibration["boot_post_ns"],
               event["timestamp"] - calibration["boot_pre_ns"])
    start_boot = tick_start_interval(calibration["starttime_ticks"],
                                     calibration["clock_ticks_per_second"])
    start_i = (event["threadStartTime"] - start_boot[1],
               event["threadStartTime"] - start_boot[0])
    final = intersect_interval(entry_i, start_i)

    # External REALTIME/BOOTTIME sampling is corroboration, not proof of the
    # cached Tracee offset: pinned Tracee reads the source clock and then epoch
    # sequentially, with no externally knowable scheduling-latency bound.
    external_i = (external["offset_low_ns"], external["offset_high_ns"])
    ext_overlap = max(external_i[0], final[0]) <= min(external_i[1], final[1])
    return {
        "status": "VERIFIED_FOR_THIS_COLLECTOR_SESSION",
        "offset_low_ns": final[0],
        "offset_high_ns": final[1],
        "source_clock_error_bound_ns": final[1] - final[0],
        "external_realtime_corrob_interval_ns": list(external_i),
        "external_realtime_corrob_overlaps": ext_overlap,
        "external_realtime_used_as_proof": False,
        "calibration_entry_interval_ns": list(entry_i),
        "calibration_thread_start_interval_ns": list(start_i),
        "calibration_sensor_locator": calibration["sensor_locator"],
        "calibration_identity": {
            "pid": calibration["pid"],
            "pathname": calibration["pathname"],
            "pid_namespace_inode": calibration["pid_namespace_inode"],
            "mount_namespace_inode": calibration["mount_namespace_inode"],
        },
        "return_value_used_for_calibration": False,
    }


def event_args(event: dict) -> dict:
    args = event.get("args")
    if type(args) is not list or event.get("argsNum") != 4:
        raise ControllerStop("openat args array/count malformed")
    out = {}
    for item in args:
        if type(item) is not dict or set(item) != {"name", "type", "value"}:
            raise ControllerStop("openat argument schema malformed")
        name = item["name"]
        if type(name) is not str or name in out:
            raise ControllerStop("duplicate/invalid openat argument")
        out[name] = (item["type"], item["value"])
    return out


def event_projection(event: dict) -> dict:
    """Strict allowlist given to the binder. Never includes returnValue."""
    return {
        "timestamp": event.get("timestamp"),
        "threadStartTime": event.get("threadStartTime"),
        "processId": event.get("processId"),
        "threadId": event.get("threadId"),
        "hostProcessId": event.get("hostProcessId"),
        "hostThreadId": event.get("hostThreadId"),
        "mountNamespace": event.get("mountNamespace"),
        "pidNamespace": event.get("pidNamespace"),
        "eventName": event.get("eventName"),
        "argsNum": event.get("argsNum"),
        "args": event.get("args"),
    }


def project_sensor_records(records: list[EventRecord]) -> list[ProjectedRecord]:
    """Physically remove outcome fields before candidate selection."""
    return [ProjectedRecord(sensor_locator(record), event_projection(record.event))
            for record in records]


def match_reference_event(binding: dict, record: ProjectedRecord, clock_map: dict) -> bool:
    event = record.event
    if "returnValue" in event:
        raise ControllerStop("binder input unexpectedly contains returnValue")
    ints = ("timestamp", "threadStartTime", "processId", "threadId",
            "hostProcessId", "hostThreadId", "mountNamespace", "pidNamespace", "argsNum")
    if any(type(event.get(k)) is not int for k in ints):
        return False
    if event["eventName"] != "openat" or event["argsNum"] != 4:
        return False
    pid = binding["pid"]
    tid = binding["tid"]
    if not (event["processId"] == pid == event["hostProcessId"] and
            event["threadId"] == tid == event["hostThreadId"]):
        return False
    if event["pidNamespace"] != parse_ns_inode(binding["pid_namespace"], "pid"):
        return False
    if event["mountNamespace"] != parse_ns_inode(binding["mount_namespace"], "mnt"):
        return False
    try:
        args = event_args(event)
    except ControllerStop:
        return False
    expected = {
        "dirfd": ("int32", binding["dirfd"]),
        "pathname": ("string", binding["pathname"]),
        "flags": ("int32", binding["flags"]),
        "mode": ("uint16", binding["mode"]),
    }
    if args != expected:
        return False
    start_boot = tick_start_interval(binding["starttime_ticks"],
                                     binding["clock_ticks_per_second"])
    start_epoch = (start_boot[0] + clock_map["offset_low_ns"],
                   start_boot[1] + clock_map["offset_high_ns"])
    if not (start_epoch[0] <= event["threadStartTime"] <= start_epoch[1]):
        return False
    entry = binding["entry_bracket_boottime_ns"]
    if (type(entry) is not list or len(entry) != 2 or
            not integer(entry[0], 1) or not integer(entry[1], entry[0])):
        return False
    entry_epoch = (entry[0] + clock_map["offset_low_ns"],
                   entry[1] + clock_map["offset_high_ns"])
    if not (entry_epoch[0] <= event["timestamp"] <= entry_epoch[1]):
        return False
    return True


def freeze_bindings(bindings: dict[str, dict], records: list[ProjectedRecord],
                    clock_map: dict) -> dict:
    """Enumerate all candidates independently; never consume/hide a candidate."""
    results = {}
    unique_by_locator: dict[tuple, list[str]] = {}
    for run_id in sorted(bindings):
        binding = bindings[run_id]
        candidates = [r for r in records if match_reference_event(binding, r, clock_map)]
        locators = [r.locator for r in candidates]
        if len(candidates) == 0:
            results[run_id] = {"status": "MISSING", "candidates": []}
        elif len(candidates) > 1:
            results[run_id] = {"status": "AMBIGUOUS", "candidates": locators}
        else:
            locator = locators[0]
            results[run_id] = {"status": "UNIQUE", "sensor_locator": locator}
            key = (locator["line"], locator["offset"], locator["length"], locator["sha256"])
            unique_by_locator.setdefault(key, []).append(run_id)

    # A single physical occurrence may not silently satisfy two references.
    for key, run_ids in unique_by_locator.items():
        if len(run_ids) > 1:
            locator = {"line": key[0], "offset": key[1], "length": key[2], "sha256": key[3]}
            for run_id in run_ids:
                results[run_id] = {
                    "status": "AMBIGUOUS_SHARED_SOURCE_RECORD",
                    "candidates": [locator],
                    "conflicting_run_ids": sorted(run_ids),
                }
    return {
        "selection_used_return_value": False,
        "binder_input_contains_return_value": False,
        "clock_mapping": clock_map,
        "matches": results,
    }


def sensor_locator(record: EventRecord) -> dict:
    return {"line": record.line_no, "offset": record.offset, "length": record.length,
            "sha256": record.sha256}


def process_start_ticks(pid: int) -> int:
    raw = Path(f"/proc/{pid}/stat").read_text()
    fields = raw[raw.rindex(")") + 2:].split()
    return int(fields[19])


def process_scope(pid: int) -> dict:
    status = Path(f"/proc/{pid}/status").read_text()
    nspid_match = re.search(r"^NSpid:\s*(.+)$", status, re.M)
    nspid = [int(x) for x in nspid_match.group(1).split()] if nspid_match else None
    return {
        "pid": pid,
        "starttime_ticks": process_start_ticks(pid),
        "clock_ticks_per_second": os.sysconf("SC_CLK_TCK"),
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "pid_namespace": os.readlink(f"/proc/{pid}/ns/pid"),
        "mount_namespace": os.readlink(f"/proc/{pid}/ns/mnt"),
        "nspid": nspid,
    }


CALIBRATOR = r'''
import ctypes,json,os,sys,time
path=sys.argv[1].encode()
_ = sys.stdin.buffer.read(1)
rpre=time.clock_gettime_ns(time.CLOCK_REALTIME)
bpre=time.clock_gettime_ns(time.CLOCK_BOOTTIME)
mpre=time.clock_gettime_ns(time.CLOCK_MONOTONIC)
c=ctypes.CDLL(None,use_errno=True)
fd=c.syscall(257,-100,path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW,0)
e=ctypes.get_errno()
mpost=time.clock_gettime_ns(time.CLOCK_MONOTONIC)
bpost=time.clock_gettime_ns(time.CLOCK_BOOTTIME)
rpost=time.clock_gettime_ns(time.CLOCK_REALTIME)
if fd>=0: os.close(fd)
print(json.dumps({"pid":os.getpid(),"boot_pre_ns":bpre,"boot_post_ns":bpost,
 "real_pre_ns":rpre,"real_post_ns":rpost,"mono_pre_ns":mpre,"mono_post_ns":mpost,
 "userspace_return":fd,"errno_on_failure":e if fd<0 else None},sort_keys=True),flush=True)
'''


def build_tracee_argv(tracee: Path, controller_pid: int, calibration_path: str,
                       signatures_dir: Path) -> list[str]:
    return [
        "sudo", "-n", str(tracee),
        "--events", f"openat.data.pathname=target,{calibration_path}",
        "--events", f"openat.data.flags={EXPECTED_FLAGS}",
        "--events", "openat.data.mode=0",
        "--scope", f"tree={controller_pid}",
        "--signatures-dir", str(signatures_dir),
        "--output", "json",
        "--log", "debug",
    ]


def verify_inputs(*, supervisor_path: Path, tracee: Path, helper: Path,
                  build_path: Path, reference_module: Path) -> dict:
    if digest(read_regular(supervisor_path, 2 * MAX_RECORD_BYTES)) != EXPECTED_SUPERVISOR_SHA256:
        raise ValueError("supervisor hash mismatch")
    if digest(read_regular(tracee, 100 * 1024 * 1024)) != EXPECTED_TRACEE_SHA256:
        raise ValueError("Tracee binary hash mismatch")
    if digest(read_regular(helper, 2 * 1024 * 1024)) != EXPECTED_HELPER_SHA256:
        raise ValueError("helper hash mismatch")
    if digest(read_regular(reference_module, MAX_RECORD_BYTES)) != EXPECTED_REFERENCE_SHA256:
        raise ValueError("reference module hash mismatch")
    # Build manifest schema/pins are verified by the reviewed supervisor in run mode;
    # inspection still records its bytes/hash without executing anything.
    build_raw = read_regular(build_path, MAX_RECORD_BYTES)
    build = strict_json(build_raw)
    required_build = {"source_sha256", "binary_sha256", "compiler", "command",
                      "architecture", "libc", "interface"}
    if type(build) is not dict or set(build) != required_build:
        raise ValueError("build manifest schema mismatch")
    if build["binary_sha256"] != EXPECTED_HELPER_SHA256:
        raise ValueError("build manifest binary pin mismatch")
    if build["source_sha256"] != EXPECTED_HELPER_SOURCE_SHA256:
        raise ValueError("build manifest source pin mismatch")
    if build["architecture"] != "x86_64" or build["interface"] != EXPECTED_HELPER_INTERFACE:
        raise ValueError("build manifest profile mismatch")
    return {
        "controller_class": CONTROLLER_CLASS,
        "supervisor_sha256": EXPECTED_SUPERVISOR_SHA256,
        "tracee_sha256": EXPECTED_TRACEE_SHA256,
        "tracee_version_pin": EXPECTED_TRACEE_VERSION,
        "helper_sha256": EXPECTED_HELPER_SHA256,
        "reference_module_sha256": EXPECTED_REFERENCE_SHA256,
        "build_manifest_sha256": digest(build_raw),
        "build_manifest": build,
        "collector_started": False,
        "helper_launched": False,
    }


class LiveCollector:
    def __init__(self, *, argv: list[str], store, clock: ClockMonitor, cancel: threading.Event):
        self.argv = argv
        self.store = store
        self.clock = clock
        self.cancel = cancel
        self.process = None
        self.ready = threading.Event()
        self.errors: list[str] = []
        self.error_lock = threading.Lock()
        self.records: list[EventRecord] = []
        self.record_lock = threading.Lock()
        self.threads: list[threading.Thread] = []
        self.clock_warning = False
        self.stdout_stream = None
        self.stderr_stream = None

    def _fail(self, message: str):
        with self.error_lock:
            self.errors.append(message)
        self.cancel.set()

    def start(self):
        self.stdout_stream = self.store.new_stream("sensor/tracee.jsonl")
        self.stderr_stream = self.store.new_stream("sensor/tracee.log")
        self.process = subprocess.Popen(
            self.argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            # Keep the caller's controlling TTY/session so sudo's default
            # tty-scoped timestamp can be reused, while isolating Tracee in
            # its own process group for bounded group signalling.
            process_group=0,
            env={**os.environ, "LANG": "C"},
        )
        self.threads = [
            threading.Thread(target=self._pump_events, daemon=True, name="efs-tracee-events"),
            threading.Thread(target=self._pump_logs, daemon=True, name="efs-tracee-logs"),
        ]
        for t in self.threads:
            t.start()

    def _read_bounded_line(self, stream, sink, label: str):
        """Read one source/log record, retaining an available malformed prefix."""
        line = stream.readline(MAX_RECORD_BYTES + 1)
        if len(line) > MAX_RECORD_BYTES:
            # Honor the per-record cap: retain exactly the first MiB, then stop.
            retained = line[:MAX_RECORD_BYTES]
            if retained:
                self.store.append(sink, retained)
            raise ControllerStop(label + " record exceeds 1 MiB; bounded prefix retained")
        if line and not line.endswith(b"\n"):
            self.store.append(sink, line)
            raise ControllerStop(label + " emitted non-newline-delimited record; bytes retained")
        return line

    def _pump_events(self):
        offset, line_no = 0, 0
        try:
            assert self.process is not None and self.process.stdout is not None
            while True:
                line = self._read_bounded_line(self.process.stdout, self.stdout_stream, "collector event")
                if not line:
                    break
                self.store.append(self.stdout_stream, line)
                line_no += 1
                event = strict_json(line)
                if type(event) is not dict:
                    raise ControllerStop("collector JSON record is not an object")
                rec = EventRecord(line_no, offset, len(line), digest(line), line, event)
                offset += len(line)
                with self.record_lock:
                    self.records.append(rec)
        except BaseException as error:
            self._fail("event pump: " + type(error).__name__ + ": " + str(error))

    def _pump_logs(self):
        try:
            assert self.process is not None and self.process.stderr is not None
            while True:
                line = self._read_bounded_line(self.process.stderr, self.stderr_stream, "collector log")
                if not line:
                    break
                self.store.append(self.stderr_stream, line)
                text = line.decode("utf-8", "replace")
                if "Tracee is ready callback" in text:
                    self.ready.set()
                if "Detect clock timing" in text:
                    self.clock_warning = True
                    self._fail("Tracee clock-support detection emitted a warning")
                try:
                    obj = strict_json(line)
                except Exception:
                    obj = None
                if isinstance(obj, dict):
                    level = obj.get("L", obj.get("level"))
                    if isinstance(level, str) and level.upper() in {"ERROR", "FATAL", "PANIC"}:
                        self._fail("Tracee error log before/during bounded capture")
        except BaseException as error:
            self._fail("log pump: " + type(error).__name__ + ": " + str(error))

    def check_alive(self):
        self.clock.check()
        if self.cancel.is_set():
            with self.error_lock:
                detail = "; ".join(self.errors) or "cancelled"
            raise ControllerStop("collector/controller cancelled: " + detail)
        if self.process is None or self.process.poll() is not None:
            raise ControllerStop("collector exited")
        if not self.ready.is_set():
            raise ControllerStop("collector readiness is stale/unavailable")

    def wait_ready(self, deadline_boottime: float):
        while not self.ready.is_set():
            self.clock.check()
            if self.process is None or self.process.poll() is not None:
                raise ControllerStop("collector exited before ready")
            if self.cancel.is_set():
                self.check_alive()
            now = time.clock_gettime(time.CLOCK_BOOTTIME)
            if now >= deadline_boottime:
                raise ControllerStop("collector readiness timeout")
            self.ready.wait(timeout=min(0.05, deadline_boottime - now))
        self.check_alive()

    def matching_records(self, predicate: Callable[[EventRecord], bool]) -> list[EventRecord]:
        with self.record_lock:
            return [record for record in self.records if predicate(record)]

    def wait_unique_match(self, predicate: Callable[[EventRecord], bool],
                          deadline_boottime: float) -> EventRecord:
        """Require one match after a bounded post-arrival quiet interval."""
        stable_since = None
        while time.clock_gettime(time.CLOCK_BOOTTIME) < deadline_boottime:
            self.check_alive()
            matches = self.matching_records(predicate)
            if len(matches) > 1:
                raise ControllerStop(
                    f"calibration candidate count {len(matches)}; require exactly one")
            now = time.clock_gettime(time.CLOCK_BOOTTIME)
            if len(matches) == 1:
                if stable_since is None:
                    stable_since = now
                if now - stable_since >= CALIBRATION_SETTLE_SECONDS:
                    return matches[0]
            else:
                stable_since = None
            time.sleep(0.02)
        count = len(self.matching_records(predicate))
        raise ControllerStop(f"calibration candidate count {count}; require exactly one")

    def shutdown(self):
        if self.process is not None and self.process.poll() is None:
            try:
                os.killpg(self.process.pid, signal.SIGINT)
            except OSError:
                pass
            try:
                self.process.wait(timeout=SHUTDOWN_SECONDS)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(self.process.pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    self.process.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    self._fail("collector termination unconfirmed")
        for t in self.threads:
            t.join(timeout=1.0)
            if t.is_alive():
                self._fail("collector pump thread did not stop: " + t.name)
        for stream in (self.stdout_stream, self.stderr_stream):
            if stream is not None:
                try:
                    stream.close()
                except OSError as error:
                    self._fail("collector stream close failed: " + str(error))


def run_calibration(*, collector: LiveCollector, store, calibration_path: Path,
                    external_map: dict, common_deadline: float) -> dict:
    # Create calibration target before the calibration child. Its creating open
    # uses different flags/mode and is excluded by the Tracee selector.
    fd = os.open(calibration_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    child = subprocess.Popen(
        [sys.executable, "-I", "-B", "-c", CALIBRATOR, str(calibration_path)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=False, close_fds=True,
    )
    try:
        scope = process_scope(child.pid)
        if scope["nspid"] != [child.pid]:
            raise ControllerStop("calibration child PID placement not host-identical")
        if child.stdin is None or child.stdout is None:
            raise ControllerStop("calibration pipes unavailable")
        child.stdin.write(b"G")
        child.stdin.flush()
        child.stdin.close()
        line = child.stdout.readline(MAX_RECORD_BYTES + 1)
        if len(line) > MAX_RECORD_BYTES:
            store.write("evaluator/calibration_receipt.partial", line[:MAX_RECORD_BYTES])
            raise ControllerStop("calibration receipt exceeds 1 MiB; bounded prefix retained")
        if line:
            store.write("evaluator/calibration_receipt.raw.jsonl", line)
        if not line.endswith(b"\n"):
            raise ControllerStop("calibration receipt malformed; available bytes retained")
        child.wait(timeout=max(0.001, min(common_deadline,
                                         time.clock_gettime(time.CLOCK_BOOTTIME) + CALIBRATION_SECONDS)
                               - time.clock_gettime(time.CLOCK_BOOTTIME)))
        if child.returncode != 0:
            raise ControllerStop("calibration process exited nonzero")
        receipt = strict_json(line)
        if type(receipt) is not dict or receipt.get("pid") != child.pid:
            raise ControllerStop("calibration receipt identity mismatch")
        for key in ("boot_pre_ns", "boot_post_ns", "real_pre_ns", "real_post_ns",
                    "mono_pre_ns", "mono_post_ns"):
            if not integer(receipt.get(key), 1):
                raise ControllerStop("calibration receipt missing clock: " + key)
        if receipt["boot_post_ns"] < receipt["boot_pre_ns"]:
            raise ControllerStop("calibration boottime bracket reversed")
        calibration = {
            "pid": child.pid,
            "pathname": str(calibration_path),
            "starttime_ticks": scope["starttime_ticks"],
            "clock_ticks_per_second": scope["clock_ticks_per_second"],
            "pid_namespace_inode": parse_ns_inode(scope["pid_namespace"], "pid"),
            "mount_namespace_inode": parse_ns_inode(scope["mount_namespace"], "mnt"),
            **receipt,
        }
        def predicate(rec: EventRecord):
            evt = rec.event
            if evt.get("eventName") != "openat" or evt.get("hostProcessId") != child.pid:
                return False
            try:
                args = event_args(evt)
            except ControllerStop:
                return False
            return args == {
                "dirfd": ("int32", -100),
                "pathname": ("string", str(calibration_path)),
                "flags": ("int32", EXPECTED_FLAGS),
                "mode": ("uint16", EXPECTED_MODE),
            }
        event_record = collector.wait_unique_match(predicate, min(common_deadline,
            time.clock_gettime(time.CLOCK_BOOTTIME) + CALIBRATION_SECONDS))
        calibration["sensor_locator"] = sensor_locator(event_record)
        clock_map = calibrate_offset(external=external_map, event=event_record.event,
                                     calibration=calibration)
        # Private calibration outcome is retained only as custody; not exported in clock mapping.
        store.json("evaluator/calibration_private.json", calibration)
        store.json("binding/clock_mapping.json", clock_map)
        return clock_map
    finally:
        if child.poll() is None:
            child.kill()
            try:
                child.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass
        try:
            calibration_path.unlink()
        except FileNotFoundError:
            pass


def validate_calibration_final(records: list[EventRecord], clock_map: dict) -> None:
    identity = clock_map.get("calibration_identity")
    if type(identity) is not dict:
        raise ControllerStop("calibration identity unavailable for final uniqueness check")
    def predicate(rec: EventRecord):
        evt = rec.event
        if evt.get("eventName") != "openat" or evt.get("hostProcessId") != identity.get("pid"):
            return False
        try:
            args = event_args(evt)
        except ControllerStop:
            return False
        return args == {
            "dirfd": ("int32", -100),
            "pathname": ("string", identity.get("pathname")),
            "flags": ("int32", EXPECTED_FLAGS),
            "mode": ("uint16", EXPECTED_MODE),
        }
    matches = [record for record in records if predicate(record)]
    if len(matches) != 1:
        raise ControllerStop(
            f"final calibration candidate count {len(matches)}; mapping not uniquely supported")
    if sensor_locator(matches[0]) != clock_map.get("calibration_sensor_locator"):
        raise ControllerStop("calibration locator changed during final source closure")


def write_binder_projection(store, projected: list[ProjectedRecord]) -> None:
    stream = store.new_stream("binding/sensor_projection.jsonl")
    try:
        for record in projected:
            if "returnValue" in record.event:
                raise ControllerStop("outcome leaked into binder projection")
            store.append(stream, canonical({"locator": record.locator, "event": record.event}) + b"\n")
    finally:
        stream.close()


def read_binding_files(root: Path) -> dict[str, dict]:
    out = {}
    binding_root = root / "binding"
    if not binding_root.is_dir():
        return out
    for child in binding_root.iterdir():
        if not child.is_dir() or re.fullmatch(r"[0-9a-f]{32}", child.name) is None:
            continue
        path = child / "binding.json"
        if path.is_file():
            raw = read_regular(path, MAX_RECORD_BYTES)
            value = strict_json(raw)
            if type(value) is not dict or value.get("run_id") != child.name:
                raise ControllerStop("binding artifact identity mismatch")
            out[child.name] = value
    return out


def write_custody_manifest(store, root: Path):
    files = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root).as_posix()
        if rel.startswith("custody/"):
            continue
        data = read_regular(path, max(MAX_RECORD_BYTES, 12 * 1024 * 1024))
        files.append({"path": rel, "bytes": len(data), "sha256": digest(data),
                      "mode": oct(stat.S_IMODE(path.stat().st_mode))})
    manifest = {"controller_class": CONTROLLER_CLASS,
                "visibility": "EVALUATOR_CUSTODY_PRIVATE", "files": files}
    store.json("custody/manifest.json", manifest)
    store.write("custody/manifest.sha256", (digest(canonical(manifest)) + "\n").encode())


def inspect_plan(args) -> dict:
    info = verify_inputs(supervisor_path=args.supervisor, tracee=args.tracee,
                         helper=args.helper, build_path=args.build,
                         reference_module=args.reference_module)
    scope = current_scope()
    require_kernel_boot_helper_baseline(scope["kernel_release"])
    cal = "/tmp/efs-clock-cal-<random>"
    info.update({
        "mode": "INSPECT_ONLY_NO_COLLECTION",
        "guest_scope": scope,
        "tracee_argv_template": build_tracee_argv(args.tracee, os.getpid(), cal,
                                                  Path("<private-empty-signatures-dir>")),
        "selector_semantics": {
            "pathname": "target OR unique calibration pathname",
            "flags": EXPECTED_FLAGS,
            "mode": EXPECTED_MODE,
            "combination": "different --events filters AND; pathname values OR",
            "return_value_filter": False,
        },
        "limits": {"helper_release_deadline_seconds": MAX_SESSION_SECONDS,
                   "frozen_contract_max_session_seconds": 180,
                   "helper_attempts": 2, "helper_retries": 0},
        "clock_calibration": "same-session outcome-blind calibration required before helper launch",
    })
    return info


def run_live(args) -> int:
    # Explicit --run is the operator authorization for this one bounded session.
    info = verify_inputs(supervisor_path=args.supervisor, tracee=args.tracee,
                         helper=args.helper, build_path=args.build,
                         reference_module=args.reference_module)
    if subprocess.run(["sudo", "-n", "true"], stdin=subprocess.DEVNULL,
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0:
        raise ControllerStop("sudo ticket unavailable; run sudo -v before --run")
    scope = current_scope()
    if scope["architecture"] != "x86_64":
        raise ControllerStop("live profile requires x86_64")
    require_kernel_boot_helper_baseline(scope["kernel_release"])
    supervisor = load_supervisor(args.supervisor)
    reference = supervisor["load_reference_module"](args.reference_module)
    build = supervisor["read_build_manifest"](args.build)
    budget = LockedBudget(supervisor["ByteBudget"]())
    store = supervisor["Store"](args.output, budget)
    store.json("control/input_pins.json", info)
    store.json("control/session_scope.json", scope)
    signatures_dir = store.path("control/empty-signatures")
    signatures_dir.mkdir(mode=0o700)
    calibration_path = Path("/tmp") / ("efs-clock-cal-" + uuid.uuid4().hex[:12])
    argv = build_tracee_argv(args.tracee, os.getpid(), str(calibration_path), signatures_dir)
    store.json("control/tracee_argv.json", argv)

    cancel = threading.Event()
    clock = ClockMonitor()
    collector = LiveCollector(argv=argv, store=store, clock=clock, cancel=cancel)
    start = time.clock_gettime(time.CLOCK_BOOTTIME)
    deadline = start + MAX_SESSION_SECONDS
    pair_summary = None
    clock_map = None
    failure = None
    persistence_failure = False

    try:
        clock.start()
        precollector_clock = clock.wait_baseline(
            min(deadline, start + CLOCK_BASELINE_SECONDS)
        )
        store.json("control/precollector_clock_baseline.json", precollector_clock)
        collector.start()
        collector.wait_ready(min(deadline, start + READY_SECONDS))
        external_map = clock.freeze_initialization()
        store.json("binding/external_clock_envelope.json", external_map)

        # Calibration is the first observed workload in this collector session.
        # If it cannot verify the cached sensor mapping, no project helper starts.
        clock_map = run_calibration(collector=collector, store=store,
                                    calibration_path=calibration_path,
                                    external_map=external_map,
                                    common_deadline=deadline)
        collector.check_alive()

        expected_scope = {
            "boot_id": scope["boot_id"],
            "pid_namespace": scope["pid_namespace"],
            "mount_namespace": scope["mount_namespace"],
            "clock_ticks_per_second": scope["clock_ticks_per_second"],
        }

        def external_guard(stage: str):
            if time.clock_gettime(time.CLOCK_BOOTTIME) >= deadline:
                raise supervisor["BoundaryStop"]("common helper-release deadline reached")
            if Path("/proc/sys/kernel/random/boot_id").read_text().strip() != scope["boot_id"]:
                raise supervisor["BoundaryStop"]("boot changed")
            if os.readlink("/proc/self/ns/pid") != scope["pid_namespace"] or \
                    os.readlink("/proc/self/ns/mnt") != scope["mount_namespace"]:
                raise supervisor["BoundaryStop"]("controller namespace placement changed")
            collector.check_alive()
            if clock_map is None or clock_map.get("status") != "VERIFIED_FOR_THIS_COLLECTOR_SESSION":
                raise supervisor["BoundaryStop"]("actual-session clock mapping not verified")
            return None

        guard = supervisor["SessionGuard"](
            start=start,
            deadline=deadline,
            expected_scope=expected_scope,
            now=lambda: time.clock_gettime(time.CLOCK_BOOTTIME),
            check_external=external_guard,
        )
        io = supervisor["SystemIO"](guard)
        pair_summary = supervisor["run_pair"](
            binary=args.helper, build=build, ref=reference, store=store,
            guard=guard, io=io,
        )
        store.json("control/reference_engine_summary_copy.json", pair_summary)

        # Brief bounded drain; no additional helper or calibration calls occur.
        end_drain = min(deadline, time.clock_gettime(time.CLOCK_BOOTTIME) + DRAIN_SECONDS)
        while time.clock_gettime(time.CLOCK_BOOTTIME) < end_drain:
            collector.check_alive()
            time.sleep(0.02)
    except (Exception, KeyboardInterrupt) as error:
        failure = type(error).__name__ + ": " + str(error)
        persistence_failure = isinstance(error, supervisor.get("PersistenceFailure", ()))
    finally:
        collector.shutdown()
        try:
            clock.stop()
        except Exception as error:
            detail = type(error).__name__ + ": " + str(error)
            failure = detail if failure is None else failure + "; " + detail

    if collector.errors:
        detail = "collector/pump errors: " + "; ".join(collector.errors)
        failure = detail if failure is None else failure + "; " + detail

    if failure is not None:
        # Disk/persistence failures leave their already durable prefix untouched;
        # do not claim a complete failure envelope if persistence itself is broken.
        if not persistence_failure:
            try:
                store.json("control/session_failure.json", {
                    "controller_class": CONTROLLER_CLASS,
                    "reason": failure,
                    "tracee_ready": collector.ready.is_set(),
                    "collector_exit_code": collector.process.returncode if collector.process else None,
                    "clock_mapping_status": clock_map["status"] if clock_map else "UNAVAILABLE",
                    "reference_engine_status": pair_summary.get("status") if pair_summary else "NOT_STARTED_OR_INCOMPLETE",
                    "source_reference_outcome_comparison": "NOT_PERFORMED",
                    "evidence_bytes_charged": budget.evidence_charged,
                    "expanded_bytes_charged": budget.expanded_charged,
                    "session_seconds": time.clock_gettime(time.CLOCK_BOOTTIME) - start,
                })
                write_custody_manifest(store, args.output)
            except Exception:
                pass
        raise ControllerStop(failure)

    # Collector is closed before the final outcome-blind binder receives input.
    bindings = read_binding_files(args.output)
    with collector.record_lock:
        records = list(collector.records)
    validate_calibration_final(records, clock_map)
    projected = project_sensor_records(records)
    write_binder_projection(store, projected)
    frozen = freeze_bindings(bindings, projected, clock_map)
    store.json("binding/frozen_matches.json", frozen)
    statuses = [v["status"] for v in frozen["matches"].values()]
    session = {
        "controller_class": CONTROLLER_CLASS,
        "collector_exit_code": collector.process.returncode if collector.process else None,
        "tracee_ready": collector.ready.is_set(),
        "clock_mapping_status": clock_map["status"] if clock_map else "UNAVAILABLE",
        "reference_engine_status": pair_summary.get("status") if pair_summary else "UNAVAILABLE",
        "binding_statuses": statuses,
        "unique_binding_count": sum(x == "UNIQUE" for x in statuses),
        "source_reference_outcome_comparison": "NOT_PERFORMED",
        "evidence_bytes_charged": budget.evidence_charged,
        "expanded_bytes_charged": budget.expanded_charged,
        "session_seconds": time.clock_gettime(time.CLOCK_BOOTTIME) - start,
    }
    store.json("control/session_result.json", session)
    write_custody_manifest(store, args.output)
    print(json.dumps(session, indent=2, sort_keys=True))
    return 0 if pair_summary and pair_summary.get("status") == "TWO_COMPLETE_REFERENCE_RECEIPTS" \
        and statuses and all(x == "UNIQUE" for x in statuses) else 2

def build_parser():
    parser = argparse.ArgumentParser(description="Phase 13C one-session bounded Tracee/reference controller")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--inspect", action="store_true", help="hash/read-only inspection; no subprocess")
    mode.add_argument("--plan", action="store_true", help="render verified live plan; no subprocess")
    mode.add_argument("--run", action="store_true", help="execute exactly one bounded collector session")
    parser.add_argument("--supervisor", required=True, type=Path)
    parser.add_argument("--tracee", required=True, type=Path)
    parser.add_argument("--helper", required=True, type=Path)
    parser.add_argument("--build", required=True, type=Path)
    parser.add_argument("--reference-module", required=True, type=Path)
    parser.add_argument("--output", type=Path)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.run and args.output is None:
        parser.error("--run requires --output")
    if not args.run and args.output is not None:
        parser.error("--output is accepted only with --run")
    try:
        if args.inspect or args.plan:
            print(json.dumps(inspect_plan(args), indent=2, sort_keys=True))
            return 0
        return run_live(args)
    except Exception as error:
        parser.exit(2, "CONTROLLER_STOP: " + type(error).__name__ + ": " + str(error) + "\n")


if __name__ == "__main__":
    raise SystemExit(main())
