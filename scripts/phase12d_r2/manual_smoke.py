"""Human-started, smoke-only collector. No detector analysis or primary execution.

Run through manual_smoke.sh in a real terminal. This file is never run by tests.
"""
import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import time

from evidence_first_soc.smoke_gate.protocol import OLD, client_argv, plan, verify
from evidence_first_soc.smoke_gate.privilege import capture_argv, authorize, launch_capture
from evidence_first_soc.campaign_preflight.protocol import action_label, canonical, sha

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'experiments/phase12d_r2/source_visibility_smoke_retry_v1'


def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def reserved_session(root, manifest):
    expected = '20260915T004309Z-phase12d-r2-source-visibility-smoke-020c07bb6145'
    if (manifest['session_id'] != expected or
            manifest['session_relative_path'] != 'data/lab_capture/' + expected or
            manifest['planned_actions'] != 10 or manifest['maximum_attempts'] != 1 or
            manifest['primary_execution_authorized'] is not False):
        raise ValueError('Not the one authorized R2 smoke reservation')
    session = root / manifest['session_relative_path']
    if session.exists() or session.is_symlink():
        raise ValueError('Reserved session already exists; no retry authorized')
    return session


def main():
    if sys.argv[1:] != ['--human-authorized-smoke-only'] or not sys.stdin.isatty():
        raise SystemExit('Use manual_smoke.sh in a human terminal; no primary mode exists.')
    os.umask(0o077)
    verification = verify(ROOT)
    integrity = json.loads((OUT / 'integrity_manifest.json').read_text())
    for relative, expected in integrity['files'].items():
        if hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() != expected:
            raise SystemExit('Phase12D handoff integrity failure')
    try:
        authorize()
    except SystemExit as exc:
        raise SystemExit('SMOKE_RETRY = NOT_STARTED_PRIVILEGE_AUTHORIZATION_UNAVAILABLE\nSMOKE_ACTIONS_EXECUTED = 0') from exc
    # One frozen session only. Never overwrite or silently choose another session.
    if not (OUT / 'smoke_session_manifest.json').exists():
        raise SystemExit('STOP: manual preflight and separately authorized successor session freeze required')
    manifest = json.loads((OUT / 'smoke_session_manifest.json').read_text())
    session = reserved_session(ROOT, manifest)
    if session.exists():
        raise SystemExit('Reserved session already exists; stop and preserve it. No automatic repeat.')
    if subprocess.check_output(['/usr/bin/zeek', '--version'], text=True).strip() != '/usr/bin/zeek version 8.0.6':
        raise SystemExit('Sensor version changed')
    # Exact local port availability checks only; bind/close emits no traffic.
    reserved = [(65001, socket.SOCK_STREAM), (65002, socket.SOCK_STREAM),
                (53535, socket.SOCK_DGRAM), (18080, socket.SOCK_STREAM),
                (18443, socket.SOCK_STREAM), (18444, socket.SOCK_DGRAM)]
    reserved += [(r['client_source_port'], socket.SOCK_DGRAM if r['action']['transport'] == 'udp'
                  else socket.SOCK_STREAM) for r in plan(ROOT)]
    for port, kind in reserved:
        with socket.socket(socket.AF_INET, kind) as sock:
            sock.bind(('127.0.0.1', port))
    for name in ('zeek', 'server', 'journal'):
        (session / name).mkdir(parents=True, exist_ok=False)
    commands = [client_argv(ROOT, session, r) for r in plan(ROOT)]
    write(session / 'resolved_commands.json', dict(capture=capture_argv(ROOT), actions=commands,
                                                  verification=verification, session_id=session.name))
    children, handles, capture = [], [], None
    started = time.monotonic()
    capture_started = None
    outcome = dict(evidence_class=manifest['evidence_class'], status='PREPARING', smoke_actions_executed=0, invalid_actions=0,
                   replacements=0, CAMPAIGN_TRIALS_EXECUTED=0, PRIMARY_CAMPAIGN_TRIALS_EXECUTED=0)

    def launch(argv, cwd, log):
        handle = log.open('ab', buffering=0)
        handles.append(handle)
        if argv == capture_argv(ROOT):
            child = launch_capture(ROOT, cwd, handle)
        else:
            child = subprocess.Popen(argv, cwd=cwd, stdout=handle, stderr=subprocess.STDOUT,
                                     start_new_session=True)
        children.append(child)
        return child

    def monitor(seconds):
        end = time.monotonic() + seconds
        while True:
            size = sum(p.stat().st_size for p in session.rglob('*') if p.is_file() and not p.is_symlink())
            if size >= 1024**3:
                raise RuntimeError('1 GiB session bound reached')
            if any(p.poll() is not None for p in children):
                raise RuntimeError('Capture or owned service exited unexpectedly')
            if capture_started is not None and time.monotonic() - capture_started >= 600:
                raise RuntimeError('600-second capture bound reached')
            left = end - time.monotonic()
            if left <= 0:
                break
            time.sleep(min(1, left))

    try:
        shutil.copyfile(ROOT / OLD / 'assets/nginx.conf', session / 'server/nginx.conf')
        cert = ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
                '-subj', '/CN=phase12b-loopback-test', '-addext',
                'subjectAltName=DNS:client.phase11f-rule-test.invalid,DNS:client.phase12a-negative.invalid,DNS:phase11f-quic-test.invalid,DNS:phase12a-quic-negative.invalid',
                '-keyout', str(session / 'server/key.pem'), '-out', str(session / 'server/cert.pem')]
        with (session / 'server/certificate_generation.txt').open('wb') as h:
            subprocess.run(cert, cwd=session / 'server', stdout=h, stderr=h, check=True, timeout=30)
        launch(['nginx', '-p', str(session / 'server') + '/', '-c', 'nginx.conf', '-g', 'daemon off;'],
               session / 'server', session / 'server/nginx_stdout.txt')
        for mode, port in [('tcp-server', 65001), ('tcp-server', 65002), ('dns-server', 53535)]:
            launch(['python3', str(ROOT / OLD / 'assets/lab_io.py'), '--phase12b-authorized', mode,
                    '--port', str(port)], session / 'server', session / f'server/{port}.txt')
        monitor(1)
        capture_started = time.monotonic()
        capture = launch(capture_argv(ROOT), session / 'zeek', session / 'capture_diagnostics.txt')
        outcome['capture_start_utc'] = utc()
        write(session / 'owned_pids.json', [p.pid for p in children])
        deadline = time.monotonic() + 15
        while b'listening on lo' not in (session / 'capture_diagnostics.txt').read_bytes():
            if time.monotonic() > deadline:
                raise RuntimeError('Capture startup not confirmed; no actions')
            monitor(1)
        outcome['status'] = 'SMOKE_RUNNING'
        previous = '0' * 64
        with (session / 'journal/actions.jsonl').open('xb', buffering=0) as journal:
            for row, argv in zip(plan(ROOT), commands, strict=True):
                monitor(0)
                rid = row['SMOKE_ACTION_ID']
                receipt_file = session / ('server/' + str(row['destination']['port']) + '.txt') if row['RULE_ID'] in ('601', '602') else session / 'server/access.log'
                before = receipt_file.stat().st_size if receipt_file.exists() else 0
                start_utc, start_epoch, start_ns = utc(), time.time(), time.monotonic_ns()
                # A separate durable intent marker survives an interrupted action.
                write(session / f'journal/{rid}.start.json', dict(SMOKE_ACTION_ID=rid,
                      RULE_ID=row['RULE_ID'], condition=row['planned_label'], start_utc=start_utc,
                      start_epoch=start_epoch, start_monotonic_ns=start_ns, command_sha256=sha(argv)))
                with (session / f'journal/{rid}.client.txt').open('xb') as h:
                    client = subprocess.Popen(argv, cwd=session / 'journal', stdout=h, stderr=h)
                    outcome['smoke_actions_executed'] += 1
                    try:
                        while client.poll() is None:
                            monitor(0)
                            if (time.monotonic_ns() - start_ns) / 1e9 > 8:
                                client.kill()
                                break
                            time.sleep(0.1)
                        code = client.wait(timeout=2)
                    finally:
                        if client.poll() is None:
                            client.kill()
                            client.wait()
                end_utc, end_epoch, end_ns = utc(), time.time(), time.monotonic_ns()
                monitor(12)
                server_bytes = receipt_file.read_bytes()[before:] if receipt_file.exists() else b''
                (session / f'journal/{rid}.server.txt').write_bytes(server_bytes)
                if row['RULE_ID'] in ('601', '602'):
                    server_ok = server_bytes.splitlines() == [f"completed {row['client_source_port']}".encode()]
                else:
                    # Frozen nginx access format lacks source port. Serial action window,
                    # loopback peer, one 204 receipt; ambiguity invalidates independently.
                    lines = server_bytes.splitlines()
                    server_ok = len(lines) == 1 and lines[0].startswith(b'127.0.0.1 ') and b' 204 ' in lines[0]
                valid_time = abs((end_epoch - start_epoch) - (end_ns - start_ns) / 1e9) <= 1 and (end_ns - start_ns) / 1e9 <= 8
                receipt = dict(exit_code=code, action_completed=server_ok, journal_valid=valid_time)
                status = action_label(row['planned_label'], receipt)
                outcome['invalid_actions'] += int(status in ('ACTION_FAILED', 'TRIAL_INVALID_OTHER'))
                entry = dict(SMOKE_ACTION_ID=rid, RULE_ID=row['RULE_ID'], condition=row['planned_label'],
                             capture_session_id=session.name, client_source_port=row['client_source_port'],
                             start_utc=start_utc, end_utc=end_utc, start_epoch=start_epoch, end_epoch=end_epoch,
                             start_monotonic_ns=start_ns, end_monotonic_ns=end_ns,
                             receipt=receipt, ACTION_STATUS=status, command_sha256=sha(argv),
                             client_receipt_sha256=hashlib.sha256((session / f'journal/{rid}.client.txt').read_bytes()).hexdigest(),
                             server_receipt_sha256=hashlib.sha256(server_bytes).hexdigest(), previous_entry_sha256=previous)
                previous = sha(entry)
                journal.write(canonical(dict(payload=entry, sha256=previous)) + b'\n')
                os.fsync(journal.fileno())
                monitor(10)
        outcome['status'] = 'SMOKE_ACTIONS_CLOSED_ANALYSIS_PENDING'
    except BaseException as exc:
        outcome['status'] = 'STOPPED_PARTIAL_NO_RETRY'
        outcome['error'] = type(exc).__name__ + ': ' + str(exc)
        outcome['infrastructure_failure'] = dict(capture_returncode=capture.poll() if capture else None,
            exited_owned_children=[dict(pid=p.pid, argv=p.args, returncode=p.poll())
                                  for p in children if p.poll() is not None],
            before_first_action=outcome['smoke_actions_executed'] == 0)
        raise
    finally:
        # Stop only retained owned PIDs; sudo forwards the supervisor's SIGINT.
        if capture is not None and capture.poll() is None:
            capture.send_signal(signal.SIGINT)
            try:
                capture.wait(timeout=35)
            except subprocess.TimeoutExpired:
                outcome['status'] = 'CAPTURE_CLOSURE_UNCONFIRMED_STOP'
        outcome['capture_exit_status'] = capture.poll() if capture else None
        outcome['capture_end_utc'] = utc() if capture is not None and capture.poll() is not None else None
        if capture is not None and capture.poll() is not None and capture.poll() != 0:
            outcome['status'] = 'CAPTURE_NOT_CLEAN_STOP'
        for child in reversed(children):
            if child is capture:
                continue
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
        for h in handles:
            h.close()
        journal_path = session / 'journal/actions.jsonl'
        if journal_path.exists() and capture is not None and capture.poll() == 0:
            outcome['closed_journal_sha256'] = hashlib.sha256(journal_path.read_bytes()).hexdigest()
        outcome['duration_seconds'] = time.monotonic() - started
        outcome['post_collection_protocol_verification'] = verify(ROOT)
        outcome['custody_status'] = ('PENDING_POST_CLOSE_PRIVILEGED_HASH_AND_REPLAY_COPY'
            if capture is not None and capture.poll() == 0 else 'BLOCKED_PENDING_CLOSURE_REVIEW')
        write(session / 'collection_state.json', outcome)
        print('STOP. No primary trials. Preserve this session:', session)
        print('Return collection_state.json and diagnostics; complete custody before source analysis.')


if __name__ == '__main__':
    main()
