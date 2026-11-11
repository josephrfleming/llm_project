"""Offline mocked launch tests; no helper main, sudo, sensor or traffic executes."""
import ast
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from evidence_first_soc.smoke_gate import privilege as p
from evidence_first_soc.smoke_gate.protocol import capture_argv as old_capture, plan

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / p.ARTIFACT


def test_capture_noninteractive_and_retains_terminal(monkeypatch, tmp_path):
    run, popen = Mock(return_value=SimpleNamespace(returncode=0)), Mock()
    monkeypatch.setattr(p.subprocess, 'run', run)
    monkeypatch.setattr(p.subprocess, 'Popen', popen)
    handle = object()
    p.launch_capture(ROOT, tmp_path, handle)
    assert run.call_args.args[0] == ['/usr/bin/sudo', '-n', '--', '/usr/bin/true']
    argv = popen.call_args.args[0]
    assert argv[argv.index('/usr/bin/sudo'):][:3] == ['/usr/bin/sudo', '-n', '--']
    assert '--foreground' in argv
    assert popen.call_args.kwargs == dict(cwd=tmp_path, stdin=p.subprocess.DEVNULL,
        stdout=handle, stderr=p.subprocess.STDOUT, start_new_session=False)
    assert argv[argv.index('/usr/bin/zeek'):] == old_capture(ROOT)[6:]


def test_missing_authorization_cannot_launch(monkeypatch):
    monkeypatch.setattr(p.subprocess, 'run', Mock(return_value=SimpleNamespace(returncode=1)))
    launch = Mock()
    monkeypatch.setattr(p.subprocess, 'Popen', launch)
    with pytest.raises(SystemExit, match='CAPTURE_PRIVILEGE_AUTHORIZATION = NOT_AVAILABLE\nSMOKE_ACTIONS_EXECUTED = 0'):
        p.launch_capture(ROOT, Path('/does-not-exist'), None)
    launch.assert_not_called()


def test_authorization_precedes_services_and_actions():
    text = (ROOT / 'scripts/phase12d_r1/manual_smoke.py').read_text()
    assert text.index('    authorize()') < text.index('sock.bind(') < text.index("        launch(['nginx'")
    assert text.index("        launch(['nginx'") < text.index('        capture = launch(') < text.index("outcome['smoke_actions_executed'] += 1")
    assert not (OUT / 'smoke_session_manifest.json').exists()


def test_no_password_mechanisms():
    for relative in ('src/evidence_first_soc/smoke_gate/privilege.py',
                     'scripts/phase12d_r1/manual_smoke.py', 'scripts/phase12d_r1/capture_preflight.py'):
        source = (ROOT / relative).read_text()
        literals = [n.value for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
        assert not {'-S', '-A', '-E', 'SUDO_ASKPASS', 'SUDO_PASSWORD'}.intersection(literals)
        assert 'getpass' not in source and 'os.environ' not in source


def test_actions_ports_timing_and_source_science_unchanged():
    delta = json.loads((OUT / 'protocol_delta.json').read_text())
    for relative, expected in delta['unchanged_files'].items():
        assert hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() == expected
    assert plan(ROOT) == delta['frozen_smoke_actions']
    old = (ROOT / 'scripts/phase12d/manual_smoke.py').read_text()
    new = (ROOT / 'scripts/phase12d_r1/manual_smoke.py').read_text()
    # Entire action executor, its journal, timeouts and inter-action spacing identical.
    assert old[old.index("        outcome['status'] = 'SMOKE_RUNNING'"):old.index('    except BaseException')] == new[new.index("        outcome['status'] = 'SMOKE_RUNNING'"):new.index('    except BaseException')]
    assert [r['client_source_port'] for r in plan(ROOT)] == list(range(43001, 43011))


def test_aborted_raw_preserved_and_no_execution():
    custody = json.loads((OUT / 'aborted_session_custody.json').read_text())
    for entry in custody['entries']:
        if entry['SHA256'] is not None:
            path = ROOT / entry['path']
            # A fresh checkout may lack ignored raw evidence; inventory remains frozen.
            if path.exists():
                assert hashlib.sha256(path.read_bytes()).hexdigest() == entry['SHA256']
    result = json.loads((OUT / 'aborted_session_result.json').read_text())
    assert result['SMOKE_ACTIONS_EXECUTED'] == result['task_smoke_actions_executed'] == result['task_capture_launches'] == 0
    assert result['source_gates_evaluated'] == result['source_gate_failures'] == []
    assert result['ALL_FIVE_SOURCE_GATES_PASS'] == 'UNTESTED'


def test_successor_freeze():
    p.verify_freeze(ROOT)


def test_preflight_has_no_services_or_actions():
    source = (ROOT / 'scripts/phase12d_r1/capture_preflight.py').read_text()
    for token in ('client_argv', 'nginx', 'socket', 'lab_io', 'plan('):
        assert token not in source
    assert 'signal.SIGINT' in source and 'child.poll() == 0' in source


def test_missing_sudo_binary_is_unavailable(monkeypatch):
    monkeypatch.setattr(p.subprocess, 'run', Mock(side_effect=FileNotFoundError))
    with pytest.raises(SystemExit, match='CAPTURE_PRIVILEGE_AUTHORIZATION = NOT_AVAILABLE'):
        p.authorize()


def test_human_authentication_order_and_no_credential_storage():
    shell = (OUT / 'manual_preflight.sh').read_text()
    assert shell.index('/usr/bin/sudo -v') < shell.index('/usr/bin/sudo -n -- /usr/bin/true') < shell.index('exec .venv/bin/python')
    for forbidden in ('sudo -S', 'sudo -A', 'sudo -E', 'SUDO_ASKPASS', 'password=', 'setcap'):
        assert forbidden not in shell
