"""Explicit dependency closure, reproducible identities and provider preflight."""

import hashlib
import json
import os
from pathlib import Path
import re

from . import VERSION
from .common import (MAX_FILES, MAX_TOTAL_BYTES, PreflightError, changed, digest,
                     identity, plain_directory, read_file, relative_name, snapshot, write_json)

PACKAGE = Path(__file__).resolve().parent


def load_spec(path, expected_sha256):
    from .profile import STATIC_INPUTS, GROUP_MINIMUMS, INDEPENDENT_TESTS, MINIMUM_TESTS, REQUIRED_TESTS
    path = Path(path).absolute()
    raw = read_file(path.parent, path.name, expected=expected_sha256)
    try:
        spec = json.loads(raw)
        files = spec["files"]
        if spec["version"] != VERSION or not isinstance(files, dict) or not 1 <= len(files) <= MAX_FILES:
            raise PreflightError("invalid bounded snapshot manifest")
        for name, value in files.items():
            relative_name(name, application=True)
            if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
                raise PreflightError("invalid dependency digest")
        for name, value in spec["required_static_inputs"].items():
            if files.get(name) != value:
                raise PreflightError("static dependency omitted or hash changed: " + name)
        if spec["required_static_inputs"] != STATIC_INPUTS:
            raise PreflightError("original frozen static inputs may not be substituted")
        if spec["independent_tests"] != INDEPENDENT_TESTS:
            raise PreflightError("independent acceptance selection changed")
        for name in spec["tests"]:
            if name not in files or not name.startswith("tests/"):
                raise PreflightError("selected test absent from closure: " + name)
        if not set(REQUIRED_TESTS).issubset(spec["tests"]) or spec["minimum_tests"] < MINIMUM_TESTS:
            raise PreflightError("original frozen regression selection/count weakened")
        if set(spec["minimum_group_cases"]) != {f"D{i}" for i in range(1, 7)}:
            raise PreflightError("all six acceptance groups must be required")
        if any(not isinstance(v, int) or v < 1 for v in spec["minimum_group_cases"].values()):
            raise PreflightError("empty acceptance group")
        if any(spec["minimum_group_cases"][k] < v for k, v in GROUP_MINIMUMS.items()):
            raise PreflightError("original acceptance case requirement weakened")
        validate_worker_scope(spec, spec["worker_write_paths"])
    except (KeyError, TypeError, json.JSONDecodeError) as error:
        raise PreflightError("malformed snapshot specification") from error
    return spec


def validate_worker_scope(spec, write_paths):
    allowed = set(spec["worker_write_paths"])
    for name in write_paths:
        relative_name(name, application=True)
        # All accepted baseline tests, static data and verifier files are protected.
        if name not in allowed or not name.startswith("src/") or name not in spec["files"]:
            raise PreflightError("worker write is outside frozen application scope: " + name)


def implementation_hashes():
    result = {p.name: digest(read_file(PACKAGE, p.name)) for p in sorted(PACKAGE.glob("*.py"))}
    result["entrypoint"] = digest(read_file(PACKAGE.parent, "prepare_efs_development_v3.py"))
    return result


def prepare(source, destination, *, python, spec_path=None, spec_sha256=None):
    from .profile import SPEC_SHA256, CONTROL_SHA256
    source = plain_directory(source)
    spec_path = Path(spec_path) if spec_path else PACKAGE / "snapshot-spec.json"
    if spec_sha256 is None:
        if spec_path.absolute() != (PACKAGE / "snapshot-spec.json").absolute():
            raise PreflightError("a custom specification needs a controller-pinned hash")
        spec_sha256 = SPEC_SHA256
    spec = load_spec(spec_path, spec_sha256)
    python = Path(os.path.abspath(python))
    if not python.is_file() or not os.access(python, os.X_OK):
        raise PreflightError("the existing test interpreter is unavailable")
    # Validate everything before creating a candidate or dispatching any provider.
    inputs = {name: read_file(source, name, expected=value, application=True)
              for name, value in sorted(spec["files"].items())}
    if sum(len(raw) for raw in inputs.values()) > MAX_TOTAL_BYTES:
        raise PreflightError("snapshot exceeds total byte bound")
    controls = {name: read_file(PACKAGE, name, expected=value)
                for name, value in sorted(CONTROL_SHA256.items())}
    destination = Path(os.path.abspath(destination))
    plain_directory(destination.parent)
    if os.path.lexists(destination):
        raise PreflightError("preparation destination must be new")
    # Build out of the worker's reach; publish only after exact copy validation.
    staging = destination.with_name(destination.name + ".preparing")
    if os.path.lexists(staging):
        raise PreflightError("preparation staging identity already exists")
    staging.mkdir()
    try:
        for subdir in ("candidate", "baseline", "control"):
            (staging / subdir).mkdir()
        for name, raw in inputs.items():
            for subdir in ("candidate", "baseline"):
                target = staging / subdir / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
                target.chmod(0o644 if subdir == "candidate" else 0o444)
        for name, raw in controls.items():
            target = staging / "control" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            target.chmod(0o444)
        manifest = dict(version=VERSION, spec_sha256=spec_sha256, spec=spec,
                        files=spec["files"], controls=CONTROL_SHA256,
                        implementation=implementation_hashes(), python=str(python),
                        python_sha256=digest(python.read_bytes()), source_root=str(source))
        snapshot_id = identity(manifest)
        write_json(staging / "snapshot-manifest.json", manifest)
        write_json(staging / "prepared.json", dict(version=VERSION, source=str(source),
                    snapshot_identity=snapshot_id, candidate="candidate", baseline="baseline", control="control"))
        (staging / "snapshot-manifest.json").chmod(0o444)
        (staging / "prepared.json").chmod(0o444)
        # Close the read/copy interval: a changing authoritative input invalidates preparation.
        for name, expected in spec["files"].items():
            read_file(source, name, expected=expected, application=True)
        expected_snapshot = {name: digest(raw) for name, raw in inputs.items()}
        for subdir in ("candidate", "baseline"):
            actual = snapshot(staging / subdir)
            if {k: v.get("sha256") for k, v in actual.items()} != expected_snapshot:
                raise PreflightError("snapshot copy mismatch")
        staging.rename(destination)
    except Exception:
        # Retain failed local staging as evidence; never delete it or launch providers.
        raise
    return {"bundle": str(destination), "snapshot_identity": snapshot_id,
            "files": len(inputs), "mode": "PREPARED_NOT_STARTED"}


def preflight(bundle, expected_identity, *, initial_candidate=True):
    bundle = plain_directory(bundle)
    manifest = json.loads(read_file(bundle, "snapshot-manifest.json"))
    prepared = json.loads(read_file(bundle, "prepared.json"))
    if identity(manifest) != expected_identity or prepared["snapshot_identity"] != expected_identity:
        raise PreflightError("prepared snapshot/controller identity changed")
    if manifest["version"] != VERSION or prepared["version"] != VERSION:
        raise PreflightError("incorrect preparation version")
    if prepared["source"] != manifest["source_root"]:
        raise PreflightError("authoritative source location changed")
    if manifest["implementation"] != implementation_hashes():
        raise PreflightError("versioned controller implementation changed")
    spec = manifest["spec"]
    if identity(spec) != manifest["spec_sha256"] or manifest["files"] != spec["files"]:
        raise PreflightError("dependency closure identity changed")
    controls = plain_directory(bundle / "control")
    for name, value in manifest["controls"].items():
        read_file(controls, name, expected=value)
        if (controls/name).stat().st_mode & 0o222:
            raise PreflightError("independent verifier became writable: " + name)
    if set(snapshot(controls)) != set(manifest["controls"]):
        raise PreflightError("unexpected protected verifier file")
    source = plain_directory(prepared["source"])
    python = Path(manifest["python"])
    if not python.is_file() or not os.access(python, os.X_OK) or digest(python.read_bytes()) != manifest["python_sha256"]:
        raise PreflightError("test interpreter identity changed")
    for name, value in manifest["files"].items():
        read_file(source, name, expected=value, application=True)
        read_file(bundle / "baseline", name, expected=value, application=True)
    if set(snapshot(bundle / "baseline")) != set(manifest["files"]):
        raise PreflightError("unexpected baseline file")
    validate_worker_scope(spec, spec["worker_write_paths"])
    candidate = plain_directory(bundle / "candidate")
    current = snapshot(candidate)
    if set(current) != set(manifest["files"]):
        raise PreflightError("unexpected or missing candidate input")
    for name, value in manifest["files"].items():
        read_file(candidate, name, expected=value if initial_candidate or name not in spec["worker_write_paths"] else None,
                  application=True)
    return manifest


def run_preflighted(bundle, expected_identity, *, run, supervisor_factory, worker_factory, write_paths):
    """Adapter boundary for the existing runner; no built-in live provider or batch."""
    manifest = preflight(bundle, expected_identity)
    validate_worker_scope(manifest["spec"], write_paths)
    supervisor = supervisor_factory()
    worker = worker_factory()
    candidate = Path(bundle).absolute() / "candidate"

    def guarded_supervisor(**kwargs):
        preflight(bundle, expected_identity, initial_candidate=False)
        return supervisor(**kwargs)

    def guarded_worker(**kwargs):
        preflight(bundle, expected_identity, initial_candidate=False)
        if Path(kwargs.get("workspace", "")).absolute() != candidate:
            raise PreflightError("worker workspace escaped candidate")
        task = kwargs.get("worker_task", {})
        task_writes = task.get("write_paths", task.get("capabilities", {}).get("write_paths", write_paths))
        validate_worker_scope(manifest["spec"], task_writes)
        before = snapshot(candidate)
        result = worker(**kwargs)
        preflight(bundle, expected_identity, initial_candidate=False)
        if any(v["path"] not in task_writes for v in changed(before, snapshot(candidate))):
            raise PreflightError("worker exceeded its task-specific edit scope")
        return result

    return run(supervisor=guarded_supervisor, worker=guarded_worker, workspace=candidate)


def runner_identity_callbacks(bundle, expected_identity):
    """Manifest identity callbacks for the existing bounded runner; no inherited Git."""
    candidate = Path(bundle).absolute() / "candidate"

    def workspace_identity(workspace):
        if Path(workspace).absolute() != candidate or os.path.lexists(candidate / ".git"):
            raise PreflightError("disposable workspace identity changed")
        return dict(identity_kind="efs-v3-manifest-no-git", snapshot_identity=expected_identity)

    def commit_reader(workspace):
        workspace_identity(workspace)
        return hashlib.sha1(("efs-v3-manifest:" + expected_identity).encode("ascii")).hexdigest()

    def integrity():
        preflight(bundle, expected_identity, initial_candidate=False)
        return dict(frozen_hashes_passed=True, frozen_tags_passed=True,
                    identity_kind="selected authoritative manifest; no experiment tag mutation",
                    snapshot_identity=expected_identity)

    return dict(workspace_commit_reader=commit_reader, workspace_git_identity=workspace_identity,
                integrity_snapshot=integrity)
