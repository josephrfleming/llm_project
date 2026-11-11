"""Offline preparation regressions. Providers are inert fakes, never SDKs/workers."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from efs_development_v3 import prepare as p
from efs_development_v3 import verify as v
from efs_development_v3.common import PreflightError, digest, encoded, identity, snapshot
from efs_development_v3.profile import SPEC_SHA256, STATIC_INPUTS, CONTROL_SHA256

PYTHON = ROOT / ".venv/bin/python"


@pytest.fixture
def source(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    spec = json.loads((p.PACKAGE / "snapshot-spec.json").read_bytes())
    for name in spec["files"]:
        target = source / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, target)
    return source


@pytest.fixture
def prepared(source, tmp_path):
    return p.prepare(source, tmp_path / "bundle", python=PYTHON)


def bundle(record):
    return Path(record["bundle"])


def rewrite(path, raw):
    path.chmod(0o644)
    path.write_bytes(raw)


def test_complete_reviewed_closure_and_exact_input_pins(prepared):
    manifest = p.preflight(bundle(prepared), prepared["snapshot_identity"])
    assert manifest["spec_sha256"] == SPEC_SHA256
    assert manifest["files"].keys() == snapshot(bundle(prepared) / "candidate").keys()
    for name, expected in STATIC_INPUTS.items():
        assert digest((bundle(prepared) / "candidate" / name).read_bytes()) == expected
    assert not any(x.startswith(("build/", "data/", "experiments/", ".venv/")) for x in manifest["files"])


@pytest.mark.parametrize("name", sorted(STATIC_INPUTS))
def test_missing_fixture_rejected_before_snapshot(source, tmp_path, name):
    (source / name).unlink()
    with pytest.raises(PreflightError, match="missing"):
        p.prepare(source, tmp_path / "missing", python=PYTHON)
    assert not (tmp_path / "missing").exists()


@pytest.mark.parametrize("name", sorted(STATIC_INPUTS))
def test_changed_fixture_rejected_before_snapshot(source, tmp_path, name):
    (source / name).write_bytes((source / name).read_bytes() + b" ")
    with pytest.raises(PreflightError, match="hash mismatch"):
        p.prepare(source, tmp_path / "changed", python=PYTHON)
    assert not (tmp_path / "changed").exists()


@pytest.mark.parametrize("component", ["leaf", "parent", "root"])
def test_symlink_dependencies_cannot_escape(source, tmp_path, component):
    name = "docs/development/response-policy.json"
    if component == "leaf":
        path = source / name
        saved = tmp_path / "outside.json"
        path.rename(saved)
        path.symlink_to(saved)
    elif component == "parent":
        path = source / "docs/development"
        saved = tmp_path / "outside"
        path.rename(saved)
        path.symlink_to(saved, target_is_directory=True)
    else:
        alias = tmp_path / "alias"
        alias.symlink_to(source, target_is_directory=True)
        source = alias
    with pytest.raises(PreflightError, match="symlink"):
        p.prepare(source, tmp_path / "escaped", python=PYTHON)


@pytest.mark.parametrize("name", ["../outside.py", "/tmp/outside.py", "src/../outside.py",
                                  "src//outside.py", ".", "build/evidence.json", "data/raw.jsonl",
                                  "experiments/historical.json", "src/private.key", "src/cache.pyc"])
def test_prohibited_manifest_entries_rejected(source, tmp_path, name):
    spec = json.loads((p.PACKAGE / "snapshot-spec.json").read_bytes())
    spec["files"][name] = "0" * 64
    path = tmp_path / "bad-spec.json"
    path.write_bytes(encoded(spec))
    with pytest.raises(PreflightError):
        p.prepare(source, tmp_path / "forbidden", python=PYTHON, spec_path=path, spec_sha256=digest(path.read_bytes()))


def test_static_input_omitted_from_reviewed_closure_rejected(source, tmp_path):
    spec = json.loads((p.PACKAGE / "snapshot-spec.json").read_bytes())
    del spec["files"][next(iter(STATIC_INPUTS))]
    path = tmp_path / "incomplete.json"
    path.write_bytes(encoded(spec))
    with pytest.raises(PreflightError, match="omitted"):
        p.prepare(source, tmp_path / "incomplete", python=PYTHON, spec_path=path, spec_sha256=digest(path.read_bytes()))


def test_custom_specification_cannot_self_authorize(source, tmp_path):
    path = tmp_path / "spec.json"
    path.write_bytes((p.PACKAGE / "snapshot-spec.json").read_bytes())
    with pytest.raises(PreflightError, match="controller-pinned"):
        p.prepare(source, tmp_path / "self-authorized", python=PYTHON, spec_path=path)


def test_reproducible_snapshot_identities_and_clean_copies(source, tmp_path):
    first = p.prepare(source, tmp_path / "one", python=PYTHON)
    second = p.prepare(source, tmp_path / "two", python=PYTHON)
    assert first["snapshot_identity"] == second["snapshot_identity"]
    assert snapshot(bundle(first)/"candidate") == snapshot(bundle(second)/"candidate")
    assert not list(bundle(first).rglob("*.pyc"))
    assert not (bundle(first)/"candidate/.git").exists()


def test_existing_destination_is_never_overwritten(source, prepared):
    before = snapshot(bundle(prepared))
    with pytest.raises(PreflightError, match="must be new"):
        p.prepare(source, bundle(prepared), python=PYTHON)
    assert snapshot(bundle(prepared)) == before


def test_unselected_repository_content_is_not_copied(source, tmp_path):
    ignored = source / "docs/not-selected.json"
    ignored.write_text('{"inert":"not part of closure"}')
    result = p.prepare(source, tmp_path/"bounded", python=PYTHON)
    assert not (bundle(result)/"candidate/docs/not-selected.json").exists()


def test_copy_interval_source_mutation_fails_without_publication(source, tmp_path, monkeypatch):
    real_read = p.read_file
    name = next(iter(STATIC_INPUTS))
    reads = []
    def changing(root, relative, **kwargs):
        raw = real_read(root, relative, **kwargs)
        if root == source and relative == name and not reads:
            reads.append(name)
            (source/name).write_bytes(raw + b" ")
        return raw
    monkeypatch.setattr(p, "read_file", changing)
    with pytest.raises(PreflightError, match="hash mismatch"):
        p.prepare(source, tmp_path/"racing", python=PYTHON)
    assert not (tmp_path/"racing").exists()
    assert (tmp_path/"racing.preparing").exists()


@pytest.mark.parametrize("name", ["../control/test_candidate.py", "control/test_candidate.py",
    "scripts/efs_development_v3/test_candidate.py", "tests/integration/test_lab_tcp_helper.py",
    "docs/development/response-policy.json", "src/evidence_first_soc/policy/authorization.py"])
def test_worker_excluded_from_verifier_and_frozen_tests(prepared, name):
    spec = p.preflight(bundle(prepared), prepared["snapshot_identity"])["spec"]
    with pytest.raises(PreflightError):
        p.validate_worker_scope(spec, [name])
    for name in CONTROL_SHA256:
        assert not (bundle(prepared)/"control"/name).is_relative_to(bundle(prepared)/"candidate")
        assert (bundle(prepared)/"control"/name).stat().st_mode & 0o222 == 0


def fake_runner(**callbacks):
    callbacks["supervisor"](state={})
    return callbacks["worker"](workspace=callbacks["workspace"], worker_task={})


@pytest.mark.parametrize("corrupt", ["source", "candidate", "control", "manifest", "source-location"])
def test_no_provider_factory_or_call_before_successful_preflight(prepared, source, corrupt):
    root = bundle(prepared)
    if corrupt == "source":
        (source / next(iter(STATIC_INPUTS))).unlink()
    elif corrupt == "candidate":
        (root / "candidate" / next(iter(STATIC_INPUTS))).unlink()
    elif corrupt == "control":
        rewrite(root / "control/assets/independent_helper_repair_acceptance.py", b"# changed\n")
    elif corrupt == "source-location":
        data = json.loads((root / "prepared.json").read_bytes())
        data["source"] = "/tmp/substituted-source"
        rewrite(root / "prepared.json", encoded(data))
    else:
        data = json.loads((root / "snapshot-manifest.json").read_bytes())
        data["spec"]["minimum_tests"] = 0
        rewrite(root / "snapshot-manifest.json", encoded(data))
    events = []
    def factory():
        events.append("provider constructed")
        return lambda **kw: events.append("provider called")
    with pytest.raises(PreflightError):
        p.run_preflighted(root, prepared["snapshot_identity"], run=fake_runner,
                         supervisor_factory=factory, worker_factory=factory,
                         write_paths=["src/evidence_first_soc/policy/lab_tcp_helper.py"])
    assert events == []


def test_fake_supervisor_worker_dispatch_only_after_preflight(prepared):
    events = []
    def supervisor_factory():
        events.append("supervisor constructed")
        return lambda **kw: events.append("supervisor called")
    def worker_factory():
        events.append("worker constructed")
        return lambda **kw: events.append("worker called") or "FAKE COMPLETE"
    result = p.run_preflighted(bundle(prepared), prepared["snapshot_identity"], run=fake_runner,
                              supervisor_factory=supervisor_factory, worker_factory=worker_factory,
                              write_paths=["src/evidence_first_soc/policy/lab_tcp_helper.py"])
    assert result == "FAKE COMPLETE"
    assert events == ["supervisor constructed", "worker constructed", "supervisor called", "worker called"]


def test_green_fake_worker_cannot_change_protected_acceptance(prepared):
    def bad_worker(**kwargs):
        rewrite(bundle(prepared)/"control/assets/independent_helper_repair_acceptance.py", b"# FAKE GREEN\n")
        return "FAKE GREEN"
    with pytest.raises(PreflightError, match="hash mismatch"):
        p.run_preflighted(bundle(prepared), prepared["snapshot_identity"], run=fake_runner,
            supervisor_factory=lambda:lambda **kw:None, worker_factory=lambda:bad_worker,
            write_paths=["src/evidence_first_soc/policy/lab_tcp_helper.py"])


def test_scope_is_checked_from_actual_worker_task(prepared):
    def run(**callbacks):
        return callbacks["worker"](workspace=callbacks["workspace"],
            worker_task={"write_paths":["tests/integration/test_lab_tcp_helper.py"]})
    with pytest.raises(PreflightError, match="scope"):
        p.run_preflighted(bundle(prepared), prepared["snapshot_identity"], run=run,
            supervisor_factory=lambda:lambda **kw:None, worker_factory=lambda:lambda **kw:None,
            write_paths=["src/evidence_first_soc/policy/lab_tcp_helper.py"])


def test_source_change_between_providers_blocks_worker(prepared, source):
    events = []
    def supervisor(**kwargs):
        events.append("FAKE supervisor")
        (source/next(iter(STATIC_INPUTS))).unlink()
    def worker(**kwargs):
        events.append("FAKE worker")
    with pytest.raises(PreflightError):
        p.run_preflighted(bundle(prepared), prepared["snapshot_identity"], run=fake_runner,
            supervisor_factory=lambda:supervisor, worker_factory=lambda:worker,
            write_paths=["src/evidence_first_soc/policy/lab_tcp_helper.py"])
    assert events == ["FAKE supervisor"]


def test_verifier_permission_change_is_detected(prepared):
    (bundle(prepared)/"control/test_candidate.py").chmod(0o644)
    with pytest.raises(PreflightError, match="writable"):
        p.preflight(bundle(prepared), prepared["snapshot_identity"])


def test_candidate_cannot_repin_its_own_acceptance(prepared):
    root = bundle(prepared)
    data = json.loads((root / "snapshot-manifest.json").read_bytes())
    data["spec"]["minimum_group_cases"]["D6"] = 0
    rewrite(root / "snapshot-manifest.json", encoded(data))
    with pytest.raises(PreflightError, match="identity"):
        p.preflight(root, prepared["snapshot_identity"])


def test_group_requirements_cannot_be_weakened_even_in_custom_spec(source, tmp_path):
    data = json.loads((p.PACKAGE / "snapshot-spec.json").read_bytes())
    data["minimum_group_cases"]["D1"] = 1
    path = tmp_path / "weak.json"
    path.write_bytes(encoded(data))
    with pytest.raises(PreflightError, match="weakened"):
        p.prepare(source, tmp_path / "weak", python=PYTHON, spec_path=path, spec_sha256=digest(path.read_bytes()))


def test_isolated_command_probe_imports_only_fresh_candidate_without_bytecode(prepared, tmp_path):
    root = bundle(prepared)
    manifest = p.preflight(root, prepared["snapshot_identity"])
    output = tmp_path / "probe"
    output.mkdir()
    before = snapshot(root / "candidate")
    argv = v.test_command(root, manifest, output)
    assert argv[1:3] == ["-I", "-B"]
    result = subprocess.run([*argv, "--probe"], cwd=root/"candidate",
                            env={"PATH":"/usr/bin:/bin", "PYTEST_DISABLE_PLUGIN_AUTOLOAD":"1"},
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    runtime = json.loads((output / "runtime-identity.json").read_bytes())
    assert runtime["isolated"] == 1 and runtime["dont_write_bytecode"] is True
    assert runtime["candidate_import_identity"] and runtime["candidate_test_identity"]
    assert runtime["application_modules"]["evidence_first_soc.policy.lab_tcp_helper"].startswith(str(root/"candidate/src"))
    assert snapshot(root / "candidate") == before
    assert not list(root.rglob("*.pyc"))


def test_driver_rejects_isolation_without_explicit_bytecode_flag(prepared, tmp_path):
    root = bundle(prepared)
    output = tmp_path / "wrong-flags"
    output.mkdir()
    # -S keeps this intentionally invalid invocation from importing editable-site
    # bootstrap modules. It fails before any application or pytest import.
    result = subprocess.run([str(PYTHON), "-I", "-S", str(root/"control/test_candidate.py"), str(root), str(output), "--probe"],
                            env={"PATH":"/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE":"1"},
                            capture_output=True, text=True, timeout=30)
    assert result.returncode != 0 and "python -I -B" in result.stderr
    assert not list(root.rglob("*.pyc"))


def test_strict_verifier_rejects_bytecode_and_keeps_evidence(prepared, tmp_path, monkeypatch):
    root = bundle(prepared)
    def fake(argv, **kwargs):
        assert argv[1:3] == ["-I", "-B"]
        assert "PYTHONDONTWRITEBYTECODE" not in kwargs["env"]
        path = root / "candidate/src/__pycache__/unauthorized.pyc"
        path.parent.mkdir()
        path.write_bytes(b"FAKE bytecode")
        return subprocess.CompletedProcess(argv, 1, "FAKE FAILED", "")
    monkeypatch.setattr(v.subprocess, "run", fake)
    result = v.verify(root, prepared["snapshot_identity"], output=tmp_path / "effects")
    assert result["passed"] is False
    assert result["checks"]["verifier_produced_no_workspace_effects"] is False
    effects = json.loads((tmp_path / "effects/workspace-effects.json").read_bytes())
    assert effects[0]["path"].endswith("unauthorized.pyc")
    assert (root / "candidate" / effects[0]["path"]).exists()


def test_verification_evidence_must_be_external(prepared):
    root = bundle(prepared)
    with pytest.raises(PreflightError, match="external"):
        v.verify(root, prepared["snapshot_identity"], output=root/"candidate/evidence")


def test_verification_cannot_write_into_authoritative_tests(prepared, source):
    with pytest.raises(PreflightError, match="external"):
        v.verify(bundle(prepared), prepared["snapshot_identity"], output=source/"tests/side-effects")


def test_missing_preflight_input_prevents_test_process(prepared, tmp_path, monkeypatch):
    (bundle(prepared)/"candidate"/next(iter(STATIC_INPUTS))).unlink()
    calls = []
    monkeypatch.setattr(v.subprocess, "run", lambda *a, **k:calls.append(a))
    with pytest.raises(PreflightError):
        v.verify(bundle(prepared), prepared["snapshot_identity"], output=tmp_path/"not-started")
    assert calls == [] and not (tmp_path/"not-started").exists()


def test_runner_registry_and_manifest_identity_callbacks(prepared):
    registry = {}
    def register(name):
        def decorator(func):
            registry[name] = func
            return func
        return decorator
    adapter = v.register_with_bounded_runner(SimpleNamespace(register_verifier=register))
    assert registry[v.VERIFIER_ID] is adapter
    callbacks = p.runner_identity_callbacks(bundle(prepared), prepared["snapshot_identity"])
    root = bundle(prepared)/"candidate"
    revision = callbacks["workspace_commit_reader"](root)
    assert len(revision) == 40 and all(c in "0123456789abcdef" for c in revision)
    assert revision == p.hashlib.sha1(("efs-v3-manifest:" + prepared["snapshot_identity"]).encode("ascii")).hexdigest()
    assert callbacks["workspace_git_identity"](root)["identity_kind"] == "efs-v3-manifest-no-git"
    assert callbacks["integrity_snapshot"]()["frozen_hashes_passed"]


def test_green_junit_without_body_reports_cannot_claim_all_groups(tmp_path):
    output = tmp_path
    spec = json.loads((p.PACKAGE / "snapshot-spec.json").read_bytes())
    members = [(group, i) for group, count in spec["minimum_group_cases"].items() for i in range(count)]
    (output/"tests.xml").write_text('<testsuites><testsuite>' + ''.join(
        '<testcase classname="fake" name="test_' + group + '_' + str(i) + '"/>' for group,i in members) + '</testsuite></testsuites>')
    (output/"runtime-identity.json").write_bytes(encoded(dict(candidate_import_identity=True, candidate_test_identity=True,
        isolated=1, dont_write_bytecode=True, boundary_events=[])))
    (output/"test-phase-reports.json").write_bytes(encoded([]))
    result = v.assess(output, spec, 0)
    assert result["checks"]["all_six_frozen_acceptance_groups_executed"] is False


def test_verification_timeout_preserves_output_and_effect_check(prepared, tmp_path, monkeypatch):
    def timeout(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, 1, output=b"FAKE partial", stderr=b"FAKE timeout")
    monkeypatch.setattr(v.subprocess, "run", timeout)
    result = v.verify(bundle(prepared), prepared["snapshot_identity"], output=tmp_path/"timed-out")
    assert result["passed"] is False and result["execution_error"] == "TimeoutExpired"
    assert (tmp_path/"timed-out/stdout.txt").read_bytes() == b"FAKE partial"
    assert result["checks"]["verifier_produced_no_workspace_effects"] is True
