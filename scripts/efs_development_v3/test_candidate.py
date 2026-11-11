"""Independent v3 driver: candidate imports, -I -B and unchanged frozen suites."""

import importlib
import json
from pathlib import Path
import sys


def main():
    bundle = Path(sys.argv[1]).resolve()
    out = Path(sys.argv[2]).resolve()
    manifest = json.loads((bundle / "snapshot-manifest.json").read_bytes())
    candidate = bundle / "candidate"
    control = bundle / "control"
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        raise RuntimeError("verification requires python -I -B")
    if out.is_relative_to(candidate) or out.is_relative_to(control):
        raise RuntimeError("verifier output must be outside candidate and control")
    sys.path[:0] = [str(control / "assets"), str(candidate / "src"),
                    str(candidate / "tests/integration")]
    boundary_events = []

    def audit(event, args):
        native_firewall_load = event == "ctypes.dlopen" and args and "nftables" in str(args[0]).lower()
        if native_firewall_load or event in {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn",
                     "os.fork", "os.kill", "os.killpg", "socket.__new__"}:
            boundary_events.append({"event": event})
            raise RuntimeError("offline verification forbids actual boundary: " + event)

    sys.addaudithook(audit)
    modules = [importlib.import_module(name) for name in manifest["spec"]["import_modules"]]
    if not all(Path(m.__file__).resolve().is_relative_to(candidate / "src") for m in modules):
        raise RuntimeError("candidate import escaped snapshot")
    import pytest
    reports = []

    class Observer:
        def pytest_runtest_logreport(self, report):
            reports.append(dict(nodeid=report.nodeid, when=report.when, outcome=report.outcome))

    status = 1
    try:
        if "--probe" in sys.argv[3:]:
            status = 0
        else:
            tests = manifest["spec"]["tests"] + [str(control / name) for name in manifest["spec"]["independent_tests"]]
            status = pytest.main(["-q", "-rs", "-p", "no:cacheprovider", "-p", "offline_guards",
                                  "--basetemp", str(out / "temporary"),
                                  "--junitxml", str(out / "tests.xml"), *tests], plugins=[Observer()])
    finally:
        application = {name: str(Path(m.__file__).resolve()) for name, m in list(sys.modules.items())
                       if (name == "evidence_first_soc" or name.startswith("evidence_first_soc."))
                       and getattr(m, "__file__", None)}
        helpers = {name: str(Path(m.__file__).resolve()) for name, m in list(sys.modules.items())
                   if name.startswith("test_") and getattr(m, "__file__", None)}
        runtime = dict(executable=sys.executable, isolated=sys.flags.isolated,
                       dont_write_bytecode=sys.dont_write_bytecode,
                       pytest_path=str(Path(pytest.__file__).resolve()),
                       application_modules=application, test_modules=helpers,
                       candidate_import_identity=bool(application) and all(Path(p).is_relative_to(candidate / "src") for p in application.values()),
                       candidate_test_identity=all(Path(p).is_relative_to(candidate / "tests") for p in helpers.values()),
                       boundary_events=boundary_events)
        (out / "runtime-identity.json").write_text(json.dumps(runtime, indent=2) + "\n")
        (out / "test-phase-reports.json").write_text(json.dumps(reports, indent=2) + "\n")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
