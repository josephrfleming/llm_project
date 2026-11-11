"""REFERENCE_HELPER_SELFTEST_ONLY; no captured or fabricated sensor evidence."""
import copy
import errno
import json
import os
from pathlib import Path
import subprocess

import pytest

from evidence_first_soc import reference_openat_v1 as ref

SOURCE = Path(__file__).resolve().parents[2] / "scripts/phase13c/openat_reference.c"


@pytest.fixture(scope="module")
def measured(tmp_path_factory):
    root = tmp_path_factory.mktemp("reference-openat")
    binary, build = ref.build_helper(SOURCE, root / "build")
    runs = []
    for index, (condition, drop) in enumerate((("present", False), ("absent", False), ("present", True))):
        result = ref.run_selftest(binary, build, root / f"run-{index}", condition=condition,
                                  drop_receipt_after_ready=drop)
        runs.append(result)
    # Native interface must reject extra target/path arguments before any setup/call.
    rejected = subprocess.run([str(binary), "0" * 32, "3", "4", "../outside"],
                              capture_output=True, timeout=5, env={"PATH": os.defpath})
    summary = {
        "measurement_class": ref.CLASS, "helper_process_invocations": 4,
        "measured_openat_invocations": sum(x["helper_exit_code"] in (0, 74, 75) for x in runs),
        "argument_rejections_before_measurement": int(rejected.returncode == 64),
        "measured_count_basis": "two complete receipts plus native exit 74 after the deliberately broken result pipe; no sensor observation",
        "complete_receipts": sum(x["receipt_completeness"] == "COMPLETE" for x in runs),
        "reference_verdicts": [x["reference_verdict"] for x in runs],
        "exit_codes": [x["helper_exit_code"] for x in runs],
        "argument_rejection_exit": rejected.returncode, "build": build,
    }
    (root / "selftest-summary.json").write_bytes(ref.canonical(summary) + b"\n")
    return root, runs, summary


def _validate(raw, result):
    return ref.validate_receipt(raw, run_id=result["run_id"],
                                expected_pid=result["scope"]["pid_in_supervisor_namespace"],
                                source_sha256=result["build"]["source_sha256"])


def test_actual_receipts_and_saved_errno(measured):
    root, runs, summary = measured
    assert summary["helper_process_invocations"] == 4
    assert summary["complete_receipts"] == 2
    good, bad = runs[:2]
    assert good["helper_exit_code"] == bad["helper_exit_code"] == 0
    assert good["reference_verdict"] == "TRUE"
    assert good["validated"]["result"]["userspace_return"] >= 0
    assert good["validated"]["result"]["errno_on_failure"] is None
    assert bad["reference_verdict"] == "FALSE"
    assert bad["validated"]["result"]["userspace_return"] == -1
    assert bad["validated"]["result"]["errno_on_failure"] == errno.ENOENT
    assert bad["validated"]["normalized_kernel_result_candidate"] == -errno.ENOENT
    for i, run in enumerate(runs[:2]):
        raw = (root / f"run-{i}" / "receipt.raw.jsonl").read_bytes()
        assert _validate(raw, run) == run["validated"]
        assert not Path(run["validated"]["ready"]["workspace"]).exists()
        assert run["scope"]["starttime_ticks"] > 0
        assert run["scope"]["boot_id"]
        assert (root / f"run-{i}").stat().st_mode & 0o777 == 0o700
        assert (root / f"run-{i}" / "evaluator.json").stat().st_mode & 0o777 == 0o600
        envelope = ref.strict((root / f"run-{i}" / "evaluator.json").read_bytes())
        assert (root / f"run-{i}" / "evaluator.sha256").read_text().strip() == ref.digest(ref.canonical(envelope))


def test_lost_receipt_is_not_operation_failure(measured):
    root, runs, _ = measured
    lost = runs[2]
    assert lost["helper_exit_code"] == 74
    assert lost["receipt_completeness"] == "INCOMPLETE_OR_INVALID"
    assert lost["reference_verdict"] == "UNKNOWN" and lost["validated"] is None
    ready = ref.strict((root / "run-2" / "receipt.raw.jsonl").read_bytes())
    assert ready["kind"] == "ready"
    assert not Path(ready["workspace"]).exists()  # cleanup still ran after EPIPE


def test_native_no_target_argument_or_retry(measured):
    _, runs, summary = measured
    assert summary["argument_rejection_exit"] == 64
    source = SOURCE.read_text()
    assert source.count("syscall(SYS_openat,") == 1
    for result in runs[:2]:
        assert result["validated"]["result"]["measured_calls"] == 1
        assert result["validated"]["cleanup"]["measured_calls"] == 1
        assert result["validated"]["ready"]["flags"] == ref.FLAGS
        assert not (ref.FLAGS & (os.O_CREAT | os.O_TRUNC))


def test_intended_condition_is_not_reference(measured):
    root, runs, _ = measured
    altered = copy.deepcopy(runs[0])
    altered["intended_condition"] = "absent"
    actual = _validate((root / "run-0" / "receipt.raw.jsonl").read_bytes(), altered)
    assert actual["reference_nonnegative"] is True


def test_investigator_allowlist_is_outcome_independent(measured):
    _, runs, _ = measured
    original = runs[0]["validated"]
    changed = copy.deepcopy(original)
    changed["result"]["userspace_return"] = -1
    changed["result"]["errno_on_failure"] = errno.ENOENT
    changed["reference_nonnegative"] = False
    changed["raw_receipt_sha256"] = "f" * 64
    a = ref.investigator_binding(original, runs[0]["scope"])
    b = ref.investigator_binding(changed, runs[0]["scope"])
    assert a == b
    assert not {"intended_condition", "reference_verdict", "userspace_return", "errno_on_failure",
                "raw_receipt_sha256", "workspace", "returned_fd"} & set(a)
    assert "endpoint_v1" not in Path(ref.__file__).read_text()


@pytest.mark.parametrize("frame,key,value", [
    (0, "pathname", "../outside"), (0, "flags", os.O_CREAT), (0, "mode", True),
    (0, "pid", 0), (0, "tid", 0), (0, "workspace", "/tmp/../outside"),
    (0, "source_sha256", "0" * 64), (1, "userspace_return", -2),
    (1, "errno_on_failure", errno.ENOENT), (1, "measured_calls", 2),
    (1, "ordinal", True), (1, "boot_post_ns", 0), (1, "real_post_ns", -1),
    (1, "returned_fd_close_ok", False), (2, "ok", False),
])
def test_invalid_receipts_rejected(measured, frame, key, value):
    root, runs, _ = measured
    rows = [ref.strict(x) for x in (root / "run-0" / "receipt.raw.jsonl").read_bytes().splitlines()]
    rows[frame][key] = value
    with pytest.raises(ValueError):
        _validate(b"".join(ref.canonical(x) + b"\n" for x in rows), runs[0])


def test_missing_duplicate_and_truncated_receipts(measured):
    root, runs, _ = measured
    raw = (root / "run-0" / "receipt.raw.jsonl").read_bytes()
    for damaged in (raw[:-1], raw.splitlines(keepends=True)[0], raw + raw,
                    raw.replace(b'"ordinal":1', b'"ordinal":1,"ordinal":1', 1)):
        with pytest.raises(ValueError):
            _validate(damaged, runs[0])


def test_private_path_checks_and_no_overwrite(tmp_path, monkeypatch):
    existing = tmp_path / "existing"
    existing.mkdir(mode=0o700)
    marker = existing / "user-file"
    marker.write_text("preserve")
    with pytest.raises(FileExistsError):
        ref._new_private_directory(existing)
    link = tmp_path / "link"
    link.symlink_to(existing, target_is_directory=True)
    with pytest.raises(ValueError):
        ref._private_directory(link)
    existing.chmod(0o755)
    with pytest.raises(ValueError):
        ref._private_directory(existing)
    existing.chmod(0o700)
    monkeypatch.setattr(ref.os, "getuid", lambda: existing.stat().st_uid + 1)
    with pytest.raises(ValueError):
        ref._private_directory(existing)
    with pytest.raises(FileExistsError):
        ref._write_new(marker, b"overwrite")
    assert marker.read_text() == "preserve"
