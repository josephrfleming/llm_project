"""Human-only Phase12E collector derived from the validated R2 machinery. No analysis."""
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

from scripts.phase12e import protocol as p
from evidence_first_soc.smoke_gate.privilege import authorize
from evidence_first_soc.campaign_preflight.protocol import canonical, sha

ROOT = p.ROOT
OLD = 'experiments/phase12a/labeled_campaign_preflight_v1'
OUT = p.OUT


def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def pretraffic(expected):
    verification = p.verify(expected, installed=True)
    authorize()  # Must fail before any bind, reservation, service, or traffic.
    paths = p.reservation()
    return verification, paths


def main():
    if len(sys.argv) != 3 or sys.argv[1] != '--collect' or not sys.stdin.isatty() or os.geteuid() == 0:
        raise SystemExit('Use the manual launcher from an unprivileged human terminal')
    os.umask(0o077)
    verification, paths = pretraffic(sys.argv[2])
    if input('Separate authorization is required. Type "'+p.AUTH_PHRASE+'": ') != p.AUTH_PHRASE:
        raise SystemExit('No execution confirmation; no services or capture started')
    manifest = p.read(OUT / 'campaign_manifest.json')
    budget = p.read(OUT / 'resource_budget.json')
    session = paths['session_relative_path']
    runtime = paths['runtime_relative_path']
    schedule = p.originals()
    replacement_reasons = {}
    all_rows = schedule + [p.replacement(r) for r in schedule]
    if subprocess.check_output(['/usr/bin/zeek', '--version'], text=True).strip() != '/usr/bin/zeek version 8.0.6':
        raise SystemExit('Sensor version changed')
    # Exact local port availability checks only; bind/close emits no traffic.
    reserved = [(65001, socket.SOCK_STREAM), (65002, socket.SOCK_STREAM),
                (53535, socket.SOCK_DGRAM), (18080, socket.SOCK_STREAM),
                (18443, socket.SOCK_STREAM), (18444, socket.SOCK_DGRAM)]
    reserved += [(r['client_source_port'], socket.SOCK_DGRAM if r['action']['transport'] == 'udp'
                  else socket.SOCK_STREAM) for r in all_rows]
    for port, kind in reserved:
        with socket.socket(socket.AF_INET, kind) as sock:
            sock.bind(('127.0.0.1', port))
    runtime.mkdir(parents=True, exist_ok=False)
    if not os.access(runtime, os.W_OK):
        raise ValueError('Private runtime not writable')
    for name in ('zeek', 'server', 'journal'):
        (session / name).mkdir(parents=True, exist_ok=False)
    commands = {r['TRIAL_ID']:p.client_argv(session, r) for r in all_rows}
    write(session / 'resolved_commands.json', dict(capture=p.capture_argv(), actions=commands,
                                                  verification=verification, session_id=session.name))
    children, handles, capture = [], [], None
    started = time.monotonic()
    capture_started = None
    outcome = dict(evidence_class=manifest['evidence_class'], status='PREPARING', executed_original_actions=0, invalid_actions=0,
                   replacements=0, CAMPAIGN_TRIALS_EXECUTED=0, PRIMARY_CAMPAIGN_TRIALS_EXECUTED=0, campaign_id=p.CAMPAIGN, protocol_hash=verification, session_id=p.SESSION)

    def launch(argv, cwd, log):
        handle = log.open('ab', buffering=0)
        handles.append(handle)
        if argv == p.capture_argv():
            authorize()
            child = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=handle,
                                     stderr=subprocess.STDOUT, start_new_session=False)
        else:
            child = subprocess.Popen(argv, cwd=cwd, stdout=handle, stderr=subprocess.STDOUT,
                                     start_new_session=True)
        children.append(child)
        return child

    def monitor(seconds):
        end = time.monotonic() + seconds
        while True:
            size = sum(p.stat().st_size for p in session.rglob('*') if p.is_file() and not p.is_symlink())
            if size >= budget['session_byte_limit']:
                raise RuntimeError('1 GiB session bound reached')
            if any(p.poll() is not None for p in children):
                raise RuntimeError('Capture or owned service exited unexpectedly')
            if capture_started is not None and time.monotonic() - capture_started >= budget['capture_graceful_limit_seconds']:
                raise RuntimeError('Frozen primary capture-time bound reached')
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
        capture = launch(p.capture_argv(), session / 'zeek', session / 'capture_diagnostics.txt')
        outcome['capture_start_utc'] = utc()
        write(session / 'owned_pids.json', [p.pid for p in children])
        deadline = time.monotonic() + 15
        while b'listening on lo' not in (session / 'capture_diagnostics.txt').read_bytes():
            if time.monotonic() > deadline:
                raise RuntimeError('Capture startup not confirmed; no actions')
            monitor(1)
        outcome['status'] = 'PRIMARY_RUNNING'
        previous = '0' * 64
        with (session / 'journal/actions.jsonl').open('xb', buffering=0) as journal:
            for slot, row in enumerate(schedule):
                slot_start = time.monotonic()
                argv = commands[row['TRIAL_ID']]
                monitor(0)
                rid = row['TRIAL_ID']
                receipt_file = session / ('server/' + str(row['destination']['port']) + '.txt') if row['rule_id'][-3:] in ('601', '602') else session / 'server/access.log'
                before = receipt_file.stat().st_size if receipt_file.exists() else 0
                start_utc, start_epoch, start_ns = utc(), time.time(), time.monotonic_ns()
                # A separate durable intent marker survives an interrupted action.
                write(session / f'journal/{rid}.start.json', dict(TRIAL_ID=rid,
                      RULE_ID=row['rule_id'][-3:], condition=row['planned_label'], start_utc=start_utc,
                      start_epoch=start_epoch, start_monotonic_ns=start_ns, command_sha256=sha(argv)))
                with (session / f'journal/{rid}.client.txt').open('xb') as h:
                    client = subprocess.Popen(argv, cwd=session / 'journal', stdout=h, stderr=h)
                    outcome['CAMPAIGN_TRIALS_EXECUTED'] += 1
                    if row.get('is_replacement'):
                        outcome['replacements'] += 1
                    else:
                        outcome['executed_original_actions'] += 1
                        outcome['PRIMARY_CAMPAIGN_TRIALS_EXECUTED'] += 1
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
                            client.wait(timeout=2)
                end_utc, end_epoch, end_ns = utc(), time.time(), time.monotonic_ns()
                monitor(12)
                server_bytes = receipt_file.read_bytes()[before:] if receipt_file.exists() else b''
                (session / f'journal/{rid}.server.txt').write_bytes(server_bytes)
                receipt, status = p.receipt_status(row, code, server_bytes, start_epoch, end_epoch, start_ns, end_ns)
                outcome['invalid_actions'] += int(status in ('ACTION_FAILED', 'TRIAL_INVALID_OTHER'))
                entry = dict(TRIAL_ID=rid, RULE_ID=row['rule_id'][-3:], condition=row['planned_label'],
                             capture_session_id=session.name, client_source_port=row['client_source_port'],
                             campaign_id=p.CAMPAIGN, protocol_hash=verification,
                             is_replacement=row.get('is_replacement', False), original_trial_id=row.get('original_trial_id', rid),
                             replacement_reason=replacement_reasons.get(rid),
                             start_utc=start_utc, end_utc=end_utc, start_epoch=start_epoch, end_epoch=end_epoch,
                             start_monotonic_ns=start_ns, end_monotonic_ns=end_ns,
                             receipt=receipt, ACTION_STATUS=status, command_sha256=sha(argv),
                             client_receipt_sha256=hashlib.sha256((session / f'journal/{rid}.client.txt').read_bytes()).hexdigest(),
                             server_receipt_sha256=hashlib.sha256(server_bytes).hexdigest(), previous_entry_sha256=previous)
                previous = sha(entry)
                journal.write(canonical(dict(payload=entry, sha256=previous)) + b'\n')
                os.fsync(journal.fileno())
                monitor(10)
                if time.monotonic()-slot_start > budget['per_slot_bound_seconds']:
                    raise RuntimeError('Frozen per-slot schedule allowance exceeded')
                reason = p.replacement_reason(receipt)
                if reason and not row.get('is_replacement'):
                    rep = p.replacement(row)
                    # Reason is journal metadata, not a change to the frozen recipe.
                    schedule.insert(slot+1, rep)
                    replacement_reasons[rep['TRIAL_ID']] = reason
        outcome['status'] = 'PRIMARY_SCHEDULE_COMPLETE'
    except BaseException as exc:
        outcome['status'] = 'STOPPED_PARTIAL_NO_RETRY'
        outcome['error'] = type(exc).__name__ + ': ' + str(exc)
        outcome['infrastructure_failure'] = dict(capture_returncode=capture.poll() if capture else None,
            exited_owned_children=[dict(pid=p.pid, argv=p.args, returncode=p.poll())
                                  for p in children if p.poll() is not None],
            before_first_action=outcome['executed_original_actions'] == 0)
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
                    child.wait(timeout=2)
        for h in handles:
            h.close()
        outcome['owned_services_closed'] = all(c.poll() is not None for c in children if c is not capture)
        journal_path = session / 'journal/actions.jsonl'
        if journal_path.exists() and capture is not None and capture.poll() == 0:
            outcome['closed_journal_sha256'] = hashlib.sha256(journal_path.read_bytes()).hexdigest()
            sealed_entries = [json.loads(line)['payload'] for line in journal_path.read_bytes().splitlines()]
            p.validate_schedule(sealed_entries, complete=outcome['status']=='PRIMARY_SCHEDULE_COMPLETE')
            p.write_new(session / 'journal/seal.json', dict(journal_sha256=outcome['closed_journal_sha256'],
                entries=len(sealed_entries), receipt_hashes={q.name:p.filehash(q) for q in (session/'journal').glob('*.txt')},
                campaign_id=p.CAMPAIGN, session_id=p.SESSION, protocol_hash=verification))
        outcome['duration_seconds'] = time.monotonic() - started
        outcome['post_collection_protocol_verification'] = p.verify(verification)
        outcome['custody_status'] = ('PENDING_POST_CLOSE_PRIVILEGED_HASH_AND_REPLAY_COPY'
            if capture is not None and capture.poll() == 0 else 'BLOCKED_PENDING_CLOSURE_REVIEW')
        write(session / 'collection_state.json', outcome)
        print('Collection ended. Preserve this exact session:', session)
        print('Use the prepared --custody-only continuation after confirmed closure; never rerun --execute.')


if __name__ == '__main__':
    main()
