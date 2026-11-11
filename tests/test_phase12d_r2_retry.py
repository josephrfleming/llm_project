"""Offline checks only. Never authenticate, launch services, capture or send traffic."""
import hashlib
import importlib.util
import json
from pathlib import Path
from unittest.mock import Mock

import pytest
from evidence_first_soc.smoke_gate import privilege
from evidence_first_soc.smoke_gate.protocol import plan

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'experiments/phase12d_r2/source_visibility_smoke_retry_v1'


def load_helper():
    spec = importlib.util.spec_from_file_location('r2_smoke', ROOT / 'scripts/phase12d_r2/manual_smoke.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read(name):
    return json.loads((OUT / name).read_text())


def test_repaired_permission_pass_and_provenance():
    r = read('repaired_preflight_result.json')
    assert r['SUCCESSOR_LOOPBACK_PREFLIGHT'] == 'PASS'
    report = r['researcher_reported']
    assert report == dict(evidence_class='PERMISSION_PREFLIGHT_INCIDENTAL_NOT_CAMPAIGN',
        status='PASS', opened_lo=True, processing_alive_five_seconds=True,
        clean_SIGINT_exit=True, capture_exit_status=0, SMOKE_ACTIONS_EXECUTED=0,
        CAMPAIGN_TRIALS_EXECUTED=0, PRIMARY_CAMPAIGN_TRIALS_EXECUTED=0)
    assert not r['source_visibility_inferred']


def test_historical_sessions_preserved():
    failure = read('prior_failure_reference.json')
    assert failure['PHASE12D_SMOKE_EXECUTION'] == 'ABORTED_CAPTURE_PRIVILEGE_HANDOFF_FAILURE'
    assert failure['smoke_actions_executed'] == failure['source_gates_evaluated'] == 0
    assert not failure['smoke_evidence_eligible']
    for path, expected in failure['references'].items():
        assert hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == expected
    old_custody = json.loads((ROOT / 'experiments/phase12d_r1/privilege_handoff_repair_v1/aborted_session_custody.json').read_text())
    for custody in [old_custody, read('repaired_preflight_custody.json')]:
        for entry in custody['entries']:
            p = ROOT / entry['path']
            if p.exists() and entry['SHA256'] is not None:
                assert hashlib.sha256(p.read_bytes()).hexdigest() == entry['SHA256']
    assert read('repaired_preflight_custody.json')['campaign_analysis_eligible'] is False


def test_exactly_one_reserved_new_session(tmp_path):
    helper = load_helper()
    manifest = read('smoke_session_manifest.json')
    target = helper.reserved_session(tmp_path, manifest)
    assert 'phase12d-r2-source-visibility-smoke' in target.name
    assert manifest['evidence_class'] == 'PHASE12D_R2_SOURCE_VISIBILITY_SMOKE_NOT_PRIMARY'
    for old in manifest['forbidden_session_ids']:
        with pytest.raises(ValueError):
            helper.reserved_session(tmp_path, dict(manifest, session_id=old,
                session_relative_path='data/lab_capture/' + old))
    target.mkdir(parents=True)
    with pytest.raises(ValueError, match='already exists'):
        helper.reserved_session(tmp_path, manifest)


def test_broken_symlink_also_consumes_session(tmp_path):
    helper = load_helper()
    manifest = read('smoke_session_manifest.json')
    target = helper.reserved_session(tmp_path, manifest)
    target.parent.mkdir(parents=True)
    target.symlink_to(tmp_path / 'missing')
    with pytest.raises(ValueError):
        helper.reserved_session(tmp_path, manifest)


def test_capture_uses_exact_repaired_path(monkeypatch, tmp_path):
    helper = load_helper()
    monkeypatch.setattr(privilege.subprocess, 'run', Mock(return_value=Mock(returncode=0)))
    popen = Mock()
    monkeypatch.setattr(privilege.subprocess, 'Popen', popen)
    helper.launch_capture(ROOT, tmp_path, None)
    assert popen.call_args.args[0] == read('smoke_session_manifest.json')['capture_argv']
    argv = popen.call_args.args[0]
    assert argv[argv.index('/usr/bin/sudo'):][:3] == ['/usr/bin/sudo', '-n', '--']
    assert popen.call_args.kwargs['stdin'] == privilege.subprocess.DEVNULL
    assert popen.call_args.kwargs['start_new_session'] is False


def test_auth_failure_stops_before_services_actions_or_bind(monkeypatch):
    helper = load_helper()
    monkeypatch.setattr(helper.sys, 'argv', ['helper', '--human-authorized-smoke-only'])
    monkeypatch.setattr(helper.sys, 'stdin', Mock(isatty=lambda: True))
    monkeypatch.setattr(helper.os, 'umask', Mock())
    monkeypatch.setattr(helper, 'authorize', Mock(side_effect=SystemExit('unavailable')))
    popen, socket, reserve = Mock(), Mock(), Mock()
    monkeypatch.setattr(helper.subprocess, 'Popen', popen)
    monkeypatch.setattr(helper.socket, 'socket', socket)
    monkeypatch.setattr(helper, 'reserved_session', reserve)
    with pytest.raises(SystemExit, match='SMOKE_RETRY = NOT_STARTED_PRIVILEGE_AUTHORIZATION_UNAVAILABLE'):
        helper.main()
    for call in (popen, socket, reserve):
        call.assert_not_called()


def test_all_baseline_science_and_history_unchanged():
    protocol = read('protocol_verification.json')
    for relative, expected in protocol['unchanged_files'].items():
        assert hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() == expected, relative
    assert plan(ROOT) == protocol['frozen_smoke_actions']
    assert [(r['RULE_ID'], r['planned_label']) for r in plan(ROOT)] == [
        (rule, label) for rule in ['601', '602', '603', '604', '606'] for label in ['POSITIVE', 'NEGATIVE']]
    assert [r['client_source_port'] for r in plan(ROOT)] == list(range(43001, 43011))
    assert all(r['CAMPAIGN_ELIGIBLE'] == 'CONDITIONAL' for r in plan(ROOT) if r['RULE_ID'] == '606')


def test_action_commands_services_ports_timing_journal_identical():
    old = (ROOT / 'scripts/phase12d_r1/manual_smoke.py').read_text()
    new = (ROOT / 'scripts/phase12d_r2/manual_smoke.py').read_text()
    for start, end in [("        shutil.copyfile", "    except BaseException"),
                       ('    reserved = ', "    for name in ('zeek'")]:
        assert old[old.index(start):old.index(end)] == new[new.index(start):new.index(end)]
    assert "journal_path.exists() and capture is not None and capture.poll() == 0" in new
    assert "if capture is not None and capture.poll() is not None and capture.poll() != 0:" in new


@pytest.mark.parametrize('args', [[], ['--primary'], ['--human-authorized-smoke-only', '--primary'], ['--replacement']])
def test_no_primary_or_alternate_mode(monkeypatch, args):
    helper = load_helper()
    monkeypatch.setattr(helper.sys, 'argv', ['helper', *args])
    auth = Mock()
    monkeypatch.setattr(helper, 'authorize', auth)
    with pytest.raises(SystemExit, match='no primary mode exists'):
        helper.main()
    auth.assert_not_called()


def test_human_wrapper_and_integrity():
    shell = (OUT / 'manual_smoke_retry.sh').read_text()
    assert shell.index('verify_handoff.py') < shell.index('/usr/bin/sudo -v') < shell.index('/usr/bin/sudo -n -- /usr/bin/true') < shell.index('exec .venv/bin/python')
    for bad in ('sudo -S', 'sudo -A', 'sudo -E', 'SUDO_ASKPASS', 'password=', 'setcap'):
        assert bad not in shell
    for relative, expected in read('integrity_manifest.json')['files'].items():
        assert hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() == expected
