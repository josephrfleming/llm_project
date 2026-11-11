"""Independent verifier v3; strict effects, complete outcomes and body coverage."""

from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET

from .common import PreflightError, changed, plain_directory, snapshot, write_json
from .prepare import preflight

VERIFIER_ID = "evidence_first_helper_offline_v3"


def test_command(bundle, manifest, output):
    return [manifest["python"], "-I", "-B", str(bundle / "control/test_candidate.py"),
            str(bundle), str(output)]


def assess(output, spec, returncode):
    """JUnit totals alone cannot establish that fixture-dependent bodies ran."""
    runtime = json.loads((output / "runtime-identity.json").read_bytes())
    phases = json.loads((output / "test-phase-reports.json").read_bytes())
    root = ET.parse(output / "tests.xml").getroot()
    cases = []
    for c in root.iter("testcase"):
        outcome = next((k for k in ("failure", "error", "skipped") if c.find(k) is not None), "passed")
        cases.append(dict(name=c.get("name", ""), suite=c.get("classname", "").split(".")[-1], outcome=outcome))
    counts = {k: sum(c["outcome"] == k for c in cases) for k in ("passed", "failure", "error", "skipped")}
    groups = {}
    for group, minimum in spec["minimum_group_cases"].items():
        prefix = "test_" + group + "_"
        members = [c for c in cases if c["name"].startswith(prefix)]
        body_calls = [c for c in phases if c["when"] == "call" and c["nodeid"].split("::")[-1].startswith(prefix)]
        groups[group] = dict(collected=len(members), passed=sum(c["outcome"] == "passed" for c in members),
                             bodies_executed=len(body_calls), bodies_passed=sum(c["outcome"] == "passed" for c in body_calls),
                             minimum=minimum)
    expected_suites = [Path(p).stem for p in spec["tests"] + spec["independent_tests"]]
    checks = dict(independent_offline_tests=returncode == 0 and counts["failure"] == counts["error"] == 0,
                  no_skipped_or_empty_acceptance=len(cases) >= spec["minimum_tests"] and counts["skipped"] == 0,
                  all_six_frozen_acceptance_groups_executed=all(g["collected"] >= g["minimum"] and
                      g["passed"] == g["collected"] == g["bodies_executed"] == g["bodies_passed"] for g in groups.values()),
                  required_test_files_collected=all(any(c["suite"] == name for c in cases) for name in expected_suites),
                  candidate_import_identity=runtime["candidate_import_identity"] and runtime["candidate_test_identity"],
                  python_isolated=runtime["isolated"] == 1,
                  bytecode_disabled=runtime["dont_write_bytecode"] is True,
                  no_actual_offline_boundary_calls=runtime["boundary_events"] == [])
    suites = {name: dict(Counter(c["outcome"] for c in cases if c["suite"] == name))
              for name in sorted({c["suite"] for c in cases})}
    return dict(checks=checks, counts=counts, groups=groups, suites=suites, cases=cases)


def verify(bundle, expected_identity, *, output, timeout=180):
    bundle = plain_directory(bundle)
    manifest = preflight(bundle, expected_identity, initial_candidate=False)
    output = Path(os.path.abspath(output))
    plain_directory(output.parent)
    source = Path(manifest["source_root"])
    if output.is_relative_to(bundle) or (output.is_relative_to(source) and not output.is_relative_to(source/"build")):
        raise PreflightError("verification output must be external to snapshot/application source")
    if os.path.lexists(output):
        raise PreflightError("verification evidence destination must be new")
    output.mkdir()
    workspace = bundle / "candidate"
    before = snapshot(workspace)
    controls_before = snapshot(bundle / "control")
    write_json(output / "workspace-before.json", before)
    argv = test_command(bundle, manifest, output)
    env = {"PATH": "/usr/bin:/bin", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "TZ": "UTC"}
    write_json(output / "command.json", dict(argv=argv, cwd=str(workspace), environment=env, timeout_seconds=timeout))
    returncode = None
    execution_error = None
    try:
        completed = subprocess.run(argv, cwd=workspace, env=env, timeout=timeout,
                                   capture_output=True, text=True, check=False)
        returncode = completed.returncode
        (output / "stdout.txt").write_text(completed.stdout)
        (output / "stderr.txt").write_text(completed.stderr)
    except (OSError, subprocess.TimeoutExpired) as error:
        execution_error = type(error).__name__
        for name in ("stdout", "stderr"):
            raw = getattr(error, name, None) or b""
            (output / (name + ".txt")).write_bytes(raw.encode() if isinstance(raw, str) else raw)
    after = snapshot(workspace)
    effects = changed(before, after)
    controls_effects = changed(controls_before, snapshot(bundle / "control"))
    write_json(output / "workspace-after.json", after)
    write_json(output / "workspace-effects.json", effects)
    write_json(output / "control-effects.json", controls_effects)
    try:
        result = assess(output, manifest["spec"], returncode)
    except (OSError, ValueError, KeyError, ET.ParseError) as error:
        result = dict(checks={"independent_offline_tests": False}, evidence_error=type(error).__name__)
    result["checks"].update(verifier_produced_no_workspace_effects=not effects,
                           protected_independent_verifier_unchanged=not controls_effects)
    result.update(passed=all(result["checks"].values()), verifier_id=VERIFIER_ID,
                  snapshot_identity=expected_identity, returncode=returncode, execution_error=execution_error,
                  evidence=str(output))
    write_json(output / "result.json", result)
    return result


def verifier_configuration(bundle, expected_identity, *, evidence_root, verification_id):
    """Freeze this configuration in the existing runner's task manifest before calls."""
    preflight(bundle, expected_identity)
    if not isinstance(verification_id, str) or not verification_id.replace("-", "").replace("_", "").isalnum():
        raise PreflightError("verification identity must be one plain directory name")
    return dict(prepared_environment=str(Path(bundle).absolute()), snapshot_identity=expected_identity,
                evidence_root=str(Path(evidence_root).absolute()), verification_id=verification_id,
                timeout_seconds=180)


def register_with_bounded_runner(bounded):
    """Use the authoritative generic registry without changing its historical v1."""
    @bounded.register_verifier(VERIFIER_ID)
    def adapter(workspace, task, baseline, previous, current):
        config = task["verifier_config"]
        bundle = Path(config["prepared_environment"]).absolute()
        if Path(workspace).absolute() != bundle / "candidate":
            raise PreflightError("bounded verifier candidate identity mismatch")
        result = verify(bundle, config["snapshot_identity"], output=Path(config["evidence_root"])/config["verification_id"],
                        timeout=min(180, config.get("timeout_seconds", 180)))
        return dict(checks=result["checks"], details={"evidence": result["evidence"], "snapshot_identity": config["snapshot_identity"]})
    return adapter
