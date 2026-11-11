"""Prospective capture launch boundary; imports perform no privileged work."""
import hashlib
import json
from pathlib import Path
import subprocess

from .protocol import capture_argv as historical_capture_argv, verify

ARTIFACT = Path('experiments/phase12d_r1/privilege_handoff_repair_v1')
AUTHORIZATION = ['/usr/bin/sudo', '-n', '--', '/usr/bin/true']


def verify_freeze(root):
    verify(root)
    manifest = json.loads((Path(root) / ARTIFACT / 'integrity_manifest.json').read_text())
    for relative, expected in manifest['files'].items():
        if hashlib.sha256((Path(root) / relative).read_bytes()).hexdigest() != expected:
            raise ValueError('Phase12D-R1 integrity failure: ' + relative)


def authorize():
    try:
        result = subprocess.run(AUTHORIZATION, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        available = result.returncode == 0
    except OSError:
        available = False
    if not available:
        raise SystemExit('CAPTURE_PRIVILEGE_AUTHORIZATION = NOT_AVAILABLE\nSMOKE_ACTIONS_EXECUTED = 0')


def capture_argv(root):
    argv = historical_capture_argv(root)
    assert argv[:7] == ['/usr/bin/timeout', '--signal=INT', '--kill-after=30s',
                        '600s', '/usr/bin/sudo', '--', '/usr/bin/zeek']
    return [argv[0], '--foreground', *argv[1:5], '-n', *argv[5:]]


def launch_capture(root, directory, diagnostics):
    # Recheck at the launch boundary; policy expiry always fails closed.
    authorize()
    return subprocess.Popen(capture_argv(root), cwd=directory,
                            stdin=subprocess.DEVNULL, stdout=diagnostics,
                            stderr=subprocess.STDOUT, start_new_session=False)
