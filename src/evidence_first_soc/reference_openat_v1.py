"""Unprivileged, evaluator-only openat reference; never imports a sensor/evaluator.

Linux x86_64 development helper. All runtime artifacts are private and local.
No collector launch or source/reference matching is implemented here.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import selectors
import shutil
import stat
import subprocess
import time
import uuid

CLASS = "REFERENCE_HELPER_SELFTEST_ONLY"
FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
MAX_RECEIPT = 8192


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def _pairs(items):
    out = {}
    for key, value in items:
        if key in out:
            raise ValueError("duplicate JSON key")
        out[key] = value
    return out


def _bad_constant(value):
    raise ValueError("nonfinite JSON value: " + value)


def strict(data):
    return json.loads(data, object_pairs_hook=_pairs, parse_constant=_bad_constant)


def _private_directory(path):
    s = path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) != 0o700:
        raise ValueError("directory must be owned, nonsymlink and mode 0700")


def _new_private_directory(path):
    # mkdir without exist_ok: never reuse or clean an existing user workspace.
    path = Path(path).absolute()
    path.mkdir(mode=0o700)
    _private_directory(path)
    return path


def _write_new(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _unprivileged():
    if os.getuid() == 0 or os.getuid() != os.geteuid() or os.getgid() != os.getegid():
        raise ValueError("unprivileged invoking user required")
    status = Path("/proc/self/status").read_text()
    for name in ("CapEff", "CapPrm", "CapAmb"):
        match = re.search(rf"^{name}:\s*([0-9a-fA-F]+)$", status, re.M)
        if not match or int(match[1], 16):
            raise ValueError("zero effective/permitted/ambient capabilities required")
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise ValueError("this helper profile is Linux x86_64 only")


def build_helper(source: Path, destination: Path):
    """Build the project helper once, using an existing compiler; no install."""
    _unprivileged()
    compiler = shutil.which("cc")
    if compiler is None:
        raise RuntimeError("BUILD_UNAVAILABLE: no existing cc")
    destination = _new_private_directory(destination)
    source = Path(source).resolve()
    source_hash = digest(source.read_bytes())
    binary = destination / "openat-reference"
    flags = ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fstack-protector-strong"]
    command = [compiler, *flags, f'-DHELPER_SOURCE_SHA256="{source_hash}"', str(source), "-o", str(binary)]
    completed = subprocess.run(command, capture_output=True, timeout=30, check=False)
    _write_new(destination / "compiler.stdout", completed.stdout)
    _write_new(destination / "compiler.stderr", completed.stderr)
    if completed.returncode:
        raise RuntimeError("BUILD_FAILED; compiler output retained")
    os.chmod(binary, 0o700)
    manifest = {
        "source_sha256": source_hash, "binary_sha256": digest(binary.read_bytes()),
        "compiler": subprocess.check_output([compiler, "--version"], text=True).splitlines()[0],
        "command": command, "architecture": platform.machine(),
        "libc": list(platform.libc_ver()), "interface": "libc syscall(SYS_openat, dirfd, target, flags, 0)",
    }
    _write_new(destination / "build.json", canonical(manifest) + b"\n")
    return binary, manifest


def process_scope(pid):
    """Read the supervisor's live child while it waits at the pre-call barrier."""
    proc = Path("/proc") / str(pid)
    raw_stat = (proc / "stat").read_text()
    fields = raw_stat[raw_stat.rindex(")") + 2:].split()
    status = (proc / "status").read_text()
    nspid = re.search(r"^NSpid:\s*(.+)$", status, re.M)
    return {
        "pid_in_supervisor_namespace": pid,
        "starttime_ticks": int(fields[19]), "clock_ticks_per_second": os.sysconf("SC_CLK_TCK"),
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "pid_namespace": os.readlink(proc / "ns/pid"),
        "mount_namespace": os.readlink(proc / "ns/mnt"),
        "nspid": [int(x) for x in nspid[1].split()] if nspid else None,
        "proc_stat_sha256": digest(raw_stat.encode()),
        "lifetime_precision": "proc stat starttime clock ticks; not Tracee entityId or exact start ns",
    }


def _integer(value, low=0, high=2**63 - 1):
    return type(value) is int and low <= value <= high


def validate_receipt(raw, *, run_id, expected_pid, source_sha256):
    """Validate transport/semantics without looking at intended condition or sensor."""
    if not isinstance(raw, bytes) or not raw.endswith(b"\n") or len(raw) > MAX_RECEIPT:
        raise ValueError("truncated/oversize receipt")
    lines = raw.splitlines()
    if len(lines) != 3:
        raise ValueError("exactly ready/result/cleanup required")
    ready, result, cleanup = [strict(line) for line in lines]
    ready_keys = {"kind", "run_id", "ordinal", "pid", "tid", "operation", "dirfd", "pathname",
                  "flags", "mode", "syscall_number", "workspace", "directory_device", "directory_inode", "source_sha256"}
    result_keys = {"kind", "run_id", "ordinal", "measured_calls", "userspace_return", "errno_on_failure",
                   "real_pre_ns", "real_post_ns", "boot_pre_ns", "boot_post_ns", "mono_pre_ns", "mono_post_ns",
                   "returned_fd_close_ok"}
    if set(ready) != ready_keys or set(result) != result_keys or set(cleanup) != {"kind", "run_id", "measured_calls", "ok"}:
        raise ValueError("unexpected receipt fields")
    if [x["kind"] for x in (ready, result, cleanup)] != ["ready", "result", "cleanup"]:
        raise ValueError("receipt order")
    if any(x["run_id"] != run_id for x in (ready, result, cleanup)) or not re.fullmatch("[0-9a-f]{32}", run_id):
        raise ValueError("run binding")
    if ready["source_sha256"] != source_sha256 or not re.fullmatch("[0-9a-f]{64}", source_sha256):
        raise ValueError("source identity")
    for key in ("pid", "tid"):
        if not _integer(ready[key], 1, 2**31 - 1) or ready[key] != expected_pid:
            raise ValueError("process/thread binding")
    if ready["operation"] != "openat" or ready["pathname"] != "target":
        raise ValueError("fixed operation/path required")
    for key, expected in (("flags", FLAGS), ("mode", 0), ("syscall_number", 257), ("ordinal", 1)):
        if type(ready[key]) is not int or ready[key] != expected:
            raise ValueError("argument identity")
    if not _integer(ready["dirfd"], 3, 2**31 - 1) or not re.fullmatch(r"/tmp/efs-openat-[A-Za-z0-9]{6}", ready["workspace"]):
        raise ValueError("private directory binding")
    if not _integer(ready["directory_device"]) or not _integer(ready["directory_inode"], 1):
        raise ValueError("directory identity")
    if type(result["ordinal"]) is not int or result["ordinal"] != 1:
        raise ValueError("ordinal")
    if any(type(x["measured_calls"]) is not int or x["measured_calls"] != 1 for x in (result, cleanup)):
        raise ValueError("exactly one measured call required")
    for clock in ("real", "boot", "mono"):
        pre, post = result[clock + "_pre_ns"], result[clock + "_post_ns"]
        if not _integer(pre, 1) or not _integer(post, pre) or post - pre > 10_000_000_000:
            raise ValueError("clock unavailable, reversed or outside bound")
    value, error = result["userspace_return"], result["errno_on_failure"]
    if not _integer(value, -1, 2**31 - 1):
        raise ValueError("not a libc openat return")
    if (value == -1 and not _integer(error, 1, 4095)) or (value >= 0 and error is not None):
        raise ValueError("errno applies only to -1 failure")
    if result["returned_fd_close_ok"] is not True or cleanup["ok"] is not True:
        raise ValueError("descriptor/workspace cleanup incomplete")
    return {"ready": ready, "result": result, "cleanup": cleanup,
            "reference_nonnegative": value >= 0,
            "normalized_kernel_result_candidate": value if value >= 0 else -error,
            "normalization_status": "CONDITIONAL_ON_ONE_SYSCALL_AND_DOCUMENTED_LIBC_MAPPING_NOT_SENSOR_VALIDATION",
            "raw_receipt_sha256": digest(raw)}


def investigator_binding(validated, scope):
    """Outcome-free allowlist; receipt hashes/condition/FD result never cross this boundary."""
    ready, result = validated["ready"], validated["result"]
    return {
        "run_id": ready["run_id"], "ordinal": 1, "operation": "openat",
        "pid": ready["pid"], "tid": ready["tid"], "dirfd": ready["dirfd"],
        "pathname": "target", "flags": ready["flags"], "mode": 0,
        "boot_id": scope["boot_id"], "starttime_ticks": scope["starttime_ticks"],
        "clock_ticks_per_second": scope["clock_ticks_per_second"], "pid_namespace": scope["pid_namespace"],
        "entry_bracket_boottime_ns": [result["boot_pre_ns"], result["boot_post_ns"]],
        "entry_bracket_realtime_ns": [result["real_pre_ns"], result["real_post_ns"]],
        "live_binding": "NOT_TESTED", "source_clock_error_bound_ns": None,
    }


def run_selftest(binary, build, destination, *, condition, drop_receipt_after_ready=False):
    """One helper launch, no retry. condition and all receipts remain evaluator-only.

    drop_receipt_after_ready is a logging-fault SELFTEST, never a sensor-loss claim.
    Persistence failure raises: do not interpret an exception as operation failure.
    """
    _unprivileged()
    if condition not in ("present", "absent"):
        raise ValueError("only controlled present/absent preparation")
    binary = Path(binary).absolute()
    if digest(binary.read_bytes()) != build["binary_sha256"]:
        raise ValueError("binary differs from build manifest")
    destination = _new_private_directory(destination)
    run_id = uuid.uuid4().hex
    control_read, control_write = os.pipe()
    receipt_read, receipt_write = os.pipe()
    process = None
    raw = bytearray()
    scope = None
    reason = None
    deadline = time.monotonic() + 10

    def read_chunk():
        with selectors.DefaultSelector() as selector:
            selector.register(receipt_read, selectors.EVENT_READ)
            if not selector.select(max(0, deadline - time.monotonic())):
                raise TimeoutError("reference channel timeout")
        data = os.read(receipt_read, 4096)
        raw.extend(data)
        if len(raw) > MAX_RECEIPT:
            raise ValueError("reference channel byte bound")
        return data

    try:
        process = subprocess.Popen([str(binary), run_id, str(control_read), str(receipt_write)],
                                   pass_fds=(control_read, receipt_write), close_fds=True,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   env={"PATH": os.defpath, "LANG": "C"})
        os.close(control_read); control_read = -1
        os.close(receipt_write); receipt_write = -1
        os.write(control_write, b"P" if condition == "present" else b"A")
        while b"\n" not in raw:
            if not read_chunk():
                raise ValueError("helper ended before ready")
        ready = strict(bytes(raw))
        if ready.get("kind") != "ready" or ready.get("pid") != process.pid or ready.get("run_id") != run_id:
            raise ValueError("invalid ready frame")
        scope = process_scope(process.pid)
        if drop_receipt_after_ready:
            os.close(receipt_read); receipt_read = -1
        os.write(control_write, b"G")
        os.close(control_write); control_write = -1
        if not drop_receipt_after_ready:
            while read_chunk():
                pass
        process.wait(timeout=max(0.01, deadline - time.monotonic()))
        if drop_receipt_after_ready:
            reason = "SELFTEST_REFERENCE_CHANNEL_CLOSED_AFTER_READY; operation result unavailable"
    except (OSError, ValueError, TimeoutError, subprocess.TimeoutExpired) as error:
        reason = type(error).__name__ + ": " + str(error)
    finally:
        for fd in (control_read, control_write, receipt_read, receipt_write):
            if fd >= 0:
                os.close(fd)
        if process is not None and process.poll() is None:
            # Closing control normally lets the helper clean up; never retry the measured call.
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                reason = "HELPER_TIMEOUT_KILLED; measurement/cleanup may be incomplete"
    validated = None
    try:
        if reason is not None or process is None or process.returncode != 0 or scope is None:
            raise ValueError(reason or "helper exit or process scope incomplete")
        validated = validate_receipt(bytes(raw), run_id=run_id, expected_pid=process.pid,
                                     source_sha256=build["source_sha256"])
    except (ValueError, TypeError, KeyError) as error:
        reason = str(error)
    _write_new(destination / "receipt.raw.jsonl", bytes(raw))
    envelope = {
        "measurement_class": CLASS, "run_id": run_id, "helper_launched": process is not None,
        "helper_exit_code": process.returncode if process else None,
        "intended_condition": condition, "scope": scope, "build": build,
        "receipt_completeness": "COMPLETE" if validated else "INCOMPLETE_OR_INVALID",
        "reference_verdict": ("TRUE" if validated["reference_nonnegative"] else "FALSE") if validated else "UNKNOWN",
        "reason": reason, "raw_receipt_sha256": digest(bytes(raw)), "raw_receipt_bytes": len(raw),
        "validated": validated, "live_binding": "NOT_TESTED",
    }
    _write_new(destination / "evaluator.json", canonical(envelope) + b"\n")
    _write_new(destination / "evaluator.sha256", (digest(canonical(envelope)) + "\n").encode())
    return envelope
