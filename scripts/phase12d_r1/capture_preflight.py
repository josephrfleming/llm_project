"""Human-only permission preflight. Contains no service or action executor."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from evidence_first_soc.smoke_gate.privilege import authorize, launch_capture, verify_freeze

ROOT = Path(__file__).resolve().parents[2]


def main():
    if sys.argv[1:] != ['--human-permission-preflight'] or not sys.stdin.isatty():
        raise SystemExit('Human terminal and permission-preflight flag required')
    verify_freeze(ROOT)
    authorize()
    if subprocess.check_output(['/usr/bin/zeek', '--version'], text=True).strip() != '/usr/bin/zeek version 8.0.6':
        raise SystemExit('Sensor version changed')
    os.umask(0o077)
    directory = ROOT / 'data/lab_capture' / (time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()) + '-phase12d-r1-permission')
    directory.mkdir(parents=True, exist_ok=False)
    result = dict(evidence_class='PERMISSION_PREFLIGHT_INCIDENTAL_NOT_CAMPAIGN',
                  SMOKE_ACTIONS_EXECUTED=0, CAMPAIGN_TRIALS_EXECUTED=0,
                  PRIMARY_CAMPAIGN_TRIALS_EXECUTED=0, status='FAIL')
    child = None
    log = directory / 'capture_diagnostics.txt'
    try:
        with log.open('xb', buffering=0) as handle:
            child = launch_capture(ROOT, directory, handle)
            (directory / 'owned_pids.json').write_text(json.dumps([child.pid]) + '\n')
            deadline = time.monotonic() + 15
            while b'listening on lo' not in log.read_bytes():
                if child.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError('Capture startup not confirmed')
                time.sleep(0.1)
            result['opened_lo'] = True
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if child.poll() is not None:
                    raise RuntimeError('Premature capture exit')
                if sum(p.stat().st_size for p in directory.iterdir() if p.is_file()) >= 1024**3:
                    raise RuntimeError('1 GiB bound reached')
                time.sleep(0.1)
            result['processing_alive_five_seconds'] = True
    finally:
        if child is not None and child.poll() is None:
            child.send_signal(signal.SIGINT)
            try:
                child.wait(timeout=35)
            except subprocess.TimeoutExpired:
                pass
        result['capture_exit_status'] = child.poll() if child else None
        result['clean_SIGINT_exit'] = child is not None and child.poll() == 0
        if result.get('processing_alive_five_seconds') and result['clean_SIGINT_exit']:
            result['status'] = 'PASS'
        (directory / 'preflight_result.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps(result, indent=2))
        print('STOP. Preserve permission evidence:', directory)
        if result['status'] != 'PASS':
            raise SystemExit('FAIL: preserve diagnostics; exact owned-process inspection required')


if __name__ == '__main__':
    main()
