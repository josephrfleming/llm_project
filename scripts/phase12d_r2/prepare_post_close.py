"""Complete offline analysis of the single closed smoke; never collect or copy evidence."""
import hashlib
import json
from pathlib import Path
import stat
import time
import resource
import sys

from evidence_first_soc.campaign_execution.audit import attribute
from evidence_first_soc.campaign_preflight.protocol import classify
from evidence_first_soc.smoke_gate.protocol import source_gate, require_custody, verify
from evidence_first_soc.zeek_native.layer import Scope, strict_object, read_records, trace_raw, canonical
from evidence_first_soc.zeek_detection.rules import load, evaluate

from evidence_first_soc.campaign_preflight.protocol import action_label, sha
from evidence_first_soc.smoke_gate.protocol import plan, primary_decision

ROOT = Path(__file__).resolve().parents[2]
FROZEN = ROOT / 'experiments/phase12d_r2/source_visibility_smoke_retry_v1'
OUT = ROOT / 'experiments/phase12d_r2/post_close_source_visibility_result_v1'
EXPECTED = '186e8c62a2debecd9430311e95bbaa6e7581af6e983d790dd1e7e8b0448d0458'


def write(name, value):
    (OUT / name).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    if sys.argv[1:] != ["--finalize-offline"]:
        raise SystemExit("Requires --finalize-offline; custody helper is never executed")
    started = time.monotonic()
    baseline = json.loads((OUT / "starting_state.json").read_text())
    assert all(digest(ROOT / p) == h for p, h in baseline["tracked_baseline"].items())
    assert digest(ROOT / "scripts/phase12d_r2/human_custody.py") == baseline["starting_hashes"]["scripts/phase12d_r2/human_custody.py"]
    verify(ROOT)
    manifest = json.loads((FROZEN / 'smoke_session_manifest.json').read_text())
    session = ROOT / manifest['session_relative_path']
    state = json.loads((session / 'collection_state.json').read_text())
    expected_state = dict(evidence_class='PHASE12D_R2_SOURCE_VISIBILITY_SMOKE_NOT_PRIMARY',
        smoke_actions_executed=10, invalid_actions=2, replacements=0, capture_exit_status=0,
        duration_seconds=229.24752722300036, status='SMOKE_ACTIONS_CLOSED_ANALYSIS_PENDING',
        CAMPAIGN_TRIALS_EXECUTED=0, PRIMARY_CAMPAIGN_TRIALS_EXECUTED=0)
    assert all(state[k] == v for k, v in expected_state.items())
    journal = session / 'journal/actions.jsonl'
    assert digest(journal) == EXPECTED == state['closed_journal_sha256']
    rows = [json.loads(line) for line in journal.read_text().splitlines()]
    assert len(rows) == 10
    commands = json.loads((session / 'resolved_commands.json').read_text())
    assert commands['session_id'] == manifest['session_id']
    previous = '0' * 64
    actions = []
    for row, planned in zip(rows, plan(ROOT), strict=True):
        r = row['payload']
        assert row['sha256'] == sha(r) and r['previous_entry_sha256'] == previous
        previous = row['sha256']
        aid = r['SMOKE_ACTION_ID']
        assert aid == planned['SMOKE_ACTION_ID'] and r['RULE_ID'] == planned['RULE_ID']
        assert r['condition'] == planned['planned_label']
        assert r['capture_session_id'] == manifest['session_id']
        assert r['client_source_port'] == planned['client_source_port']
        assert r['command_sha256'] == sha(commands['actions'][len(actions)])
        client, server = [session / f'journal/{aid}.{side}.txt' for side in ('client', 'server')]
        assert digest(client) == r['client_receipt_sha256']
        assert digest(server) == r['server_receipt_sha256']
        lines = server.read_bytes().splitlines()
        if r['RULE_ID'] in ('601', '602'):
            server_ok = lines == [f"completed {planned['client_source_port']}".encode()]
        else:
            server_ok = len(lines) == 1 and lines[0].startswith(b'127.0.0.1 ') and b' 204 ' in lines[0]
        elapsed = (r['end_monotonic_ns'] - r['start_monotonic_ns']) / 1e9
        timing_ok = abs((r['end_epoch'] - r['start_epoch']) - elapsed) <= 1 and elapsed <= 8
        receipt = dict(exit_code=r['receipt']['exit_code'], action_completed=server_ok, journal_valid=timing_ok)
        assert receipt == r['receipt']
        assert action_label(r['condition'], receipt) == r['ACTION_STATUS']
        actions.append(dict(SMOKE_ACTION_ID=aid, RULE_ID=r['RULE_ID'], condition=r['condition'],
            ACTION_STATUS=r['ACTION_STATUS'], receipt=receipt,
            client_receipt_state='HASH_VERIFIED_EXIT_' + str(receipt['exit_code']),
            server_receipt_state='HASH_VERIFIED_QUALIFYING' if server_ok else 'HASH_VERIFIED_NO_QUALIFYING_RECEIPT'))
    invalid = [a['SMOKE_ACTION_ID'] for a in actions if a['ACTION_STATUS'] in ('ACTION_FAILED', 'TRIAL_INVALID_OTHER')]
    assert invalid == ['SMOKE-606-POSITIVE', 'SMOKE-606-NEGATIVE']
    write('closed_journal_verification.json', dict(path=str(journal.relative_to(ROOT)), SHA256=EXPECTED,
        hash_match=True, hash_chain_valid=True, receipt_hashes_verified=20, mechanical_status_matches=10))
    write('action_validity.json', dict(valid_actions=8, invalid_actions=2, invalid_action_ids=invalid, actions=actions))
    complete_analysis(manifest, state, rows, actions, baseline, started)


EXPECTED_TELEMETRY = dict(zip(
    ('capture.pcap', 'conn.log', 'dns.log', 'files.log', 'http.log', 'packet_filter.log',
     'quic.log', 'ssl.log', 'weird.log', 'x509.log'),
    ('25bbb3a0f7702d190adc280249a6dc34430d718cc84fc98b7e744b21f07013a4',
     '3f81bff24880e444d362cc45515f1aea5c623ccee25d0025394479ef3138d785',
     'b78ef7a13fb16d159804594655e4f45257131360e79d484bfcf0faac06cba699',
     '81a4ed8373dafb8ebf8be12a4c2426687db7c0e30f9ae766a09c4a394f5495d0',
     '77a48d05c75cae832ce2ac0401d8c740ab2011edb3dfc61d3d03ff3159f92322',
     '1a18bcf7d9181857dccf046316c02f7895c7225d007b19bd9331dedc65ab7a9e',
     '8dfe6fab91b66e5676575db9283a99fd32b72916cae29b3962976860e8651786',
     '82553b6843e65e0be82e777c01ea4bb93f46fe7155e32c4ac941bb31fb3d22ad',
     '3edcce525f293806106ecb0da8e0fb965168e633bcf3e1d51fb927f72e813c3e',
     '28ef39422884e1bc4733e51ab04c26641c2e11b609cb86febff813a65be4d3c1')))


def validate_json_lines(path):
    records = valid = 0
    malformed = []
    with path.open('rb') as stream:
        for records, raw in enumerate(stream, 1):
            try:
                strict_object(raw)
                valid += 1
            except (ValueError, UnicodeError):
                malformed.append(records)
    return dict(file=path.name, records=records, valid_JSON_objects=valid,
                malformed_records=len(malformed), malformed_line_numbers=malformed)


def verify_custody(manifest):
    path = ROOT / 'build/phase12d_r2_post_close/researcher_custody.json'
    custody = json.loads(path.read_text())
    require_custody(custody['AUTHORITATIVE_HASH_FAILURES'], custody['REPLAY_COPY_HASH_MISMATCHES'], True)
    assert custody['source_analysis_executed'] is False
    assert custody['session_id'] == manifest['session_id']
    assert custody['authoritative'] == custody['authoritative_after']
    indexed = {e['path']: e for e in custody['authoritative']}
    assert len(indexed) == len(custody['authoritative'])
    session = ROOT / manifest['session_relative_path']
    replay = ROOT / manifest['replay_relative_path']
    assert not replay.is_symlink()
    assert {p.name for p in replay.iterdir()} == set(EXPECTED_TELEMETRY)
    assert not (replay / 'server/key.pem').exists()
    assert not list(replay.rglob('*.pem'))
    assert custody['excluded_private_keys'] == [str((session / 'server/key.pem').relative_to(ROOT))]
    copies = {Path(e['path']).name: e for e in custody['replay']}
    assert len(copies) == len(custody['replay']) == 10
    verified = []
    for name, expected in EXPECTED_TELEMETRY.items():
        authority = indexed[str((session / 'zeek' / name).relative_to(ROOT))]
        assert authority['SHA256'] == expected
        assert (authority['uid'], authority['gid'], authority['mode']) == (0, 0, '0600')
        copy = copies[name]
        target = replay / name
        assert copy['path'] == str(target.relative_to(ROOT))
        assert not target.is_symlink() and target.is_file()
        st = target.stat()
        assert stat.S_IMODE(st.st_mode) == 0o600
        assert copy['mode'] == '0600' and copy['uid'] == copy['gid'] == 1000
        assert st.st_size == copy['bytes'] == authority['bytes']
        assert digest(target) == copy['SHA256'] == expected
        verified.append(dict(file=name, bytes=st.st_size, SHA256=expected,
            authoritative_path=authority['path'], replay_path=copy['path'], mode='0600'))
    # Only the readable non-telemetry files are independently rehashed here.
    # Root-only telemetry is verified by the completed human before/after inventory.
    readable = []
    for entry in custody['authoritative']:
        p = ROOT / entry['path']
        assert p.is_relative_to(session) and not p.is_symlink()
        if p.parent == session / 'zeek':
            continue
        assert p.stat().st_size == entry['bytes'] and digest(p) == entry['SHA256']
        readable.append(entry['path'])
    write('authoritative_custody.json', dict(status='VERIFIED_COMPLETED_HUMAN_CUSTODY',
        AUTHORITATIVE_HASH_FAILURES=0, custody_result_sha256=digest(path),
        helper_sha256=digest(ROOT / 'scripts/phase12d_r2/human_custody.py'),
        helper_identity_basis='Current helper equals adopted starting hash; not rerun or rewritten',
        privileged_authoritative_before_after_equal=True,
        human_verified_authoritative_files=len(indexed), human_verified_telemetry_files=10,
        current_independently_rehashed_nontelemetry_files=len(readable),
        current_privileged_telemetry_rehash_performed=False,
        authoritative_inventory=custody['authoritative'],
        source_analysis_executed_by_human_helper=False,
        second_invocation='Reported noclobber refusal preserved; not a failure of the successful inventory',
        authoritative_content_or_permissions_modified=False))
    write('replay_verification.json', dict(status='PASS', files=verified, replay_files_verified=10,
        REPLAY_COPY_HASH_MISMATCHES=0, independent_current_rehash=True,
        private_key_excluded=True, replay_created_or_overwritten=False,
        ownership_basis='Human inventory uid/gid 1000; current read succeeded; mode independently checked'))
    return replay, indexed


def binding(o, replay, indexed, manifest):
    raw = trace_raw(o, replay)
    authoritative_path = manifest['session_relative_path'] + '/zeek/' + o.raw.source_file
    assert o.raw.file_sha256 == indexed[authoritative_path]['SHA256']
    return dict(source_record_id=o.source_record_id, raw_locator=o.raw.model_dump(mode='json'),
        raw_bytes_verified=True, authoritative_path=authoritative_path,
        authoritative_file_sha256=indexed[authoritative_path]['SHA256'],
        authoritative_binding_basis='Human before/after whole-file hash equals independently rehashed replay',
        normalized_observation_sha256=hashlib.sha256(canonical(o.model_dump(mode='json')).encode()).hexdigest(),
        normalization_disposition=o.disposition, normalized_type=o.observation_type,
        normalized_field_names=sorted(o.facts), raw_sha256=hashlib.sha256(raw).hexdigest())


def complete_analysis(manifest, state, journal, actions, baseline, started):
    session = ROOT / manifest['session_relative_path']
    replay, indexed = verify_custody(manifest)
    diagnostics = (session / 'capture_diagnostics.txt').read_text()
    assert '79 packets received' in diagnostics and '0 (0.00%) dropped' in diagnostics
    assert '0 (0.00%) not processed' in diagnostics and 'received termination signal' in diagnostics
    timings = {}
    t = time.perf_counter()
    validation = [validate_json_lines(p) for p in sorted(replay.glob('*.log'))]
    write('json_validation.json', dict(files=validation, pcap_excluded=True,
        status='PASS' if not any(v['malformed_records'] for v in validation) else 'FAIL'))
    timings['json_validation_seconds'] = time.perf_counter() - t
    assert not any(v['malformed_records'] for v in validation), 'Malformed lines reported; stop analysis'
    t = time.perf_counter()
    observations = [o for p in sorted(replay.glob('*.log')) for o in
                    read_records(p, Scope(sensor='phase12a-lab', capture=manifest['session_id']))]
    timings['normalization_seconds'] = time.perf_counter() - t
    requirements = {r['rule_id'][-3:]: r for r in json.loads((ROOT /
        'experiments/phase12a/labeled_campaign_preflight_v1/source_visibility_requirements.json').read_text())['rules']}
    rules = {r.loaded.reference.rule_id[-3:]: r for r in load()}
    trials = []
    t = time.perf_counter()
    for row in journal:
        r = row['payload']
        trial = dict(r, family=requirements[r['RULE_ID']]['family'],
                     owned_source='127.0.0.1', owned_destination='127.0.0.1')
        trials.append((trial, attribute(trial, observations)))
    timings['source_attribution_seconds'] = time.perf_counter() - t
    # Every matching primary-family record is retained. Cross-action assignment is ambiguous.
    owners = {}
    for trial, found in trials:
        for o in found:
            owners.setdefault(o.source_record_id, []).append(trial['SMOKE_ACTION_ID'])
    outputs, chains = [], []
    timings['traceability_seconds'] = timings['applicability_rule_seconds'] = 0
    for trial, found in trials:
        rule_id = trial['RULE_ID']; req = requirements[rule_id]
        valid = trial['ACTION_STATUS'] in ('POSITIVE_CONDITION_PERFORMED', 'NEGATIVE_TWIN_PERFORMED')
        unambiguous = all(len(owners[o.source_record_id]) == 1 for o in found)
        present = bool(found) and all(all(f in o.original_fields and o.original_fields[f] is not None
                                       for f in req['required_fields']) for o in found)
        gate = source_gate(req, [o.original_fields for o in found], action_valid=valid,
                           sensor_ok=True, unambiguous=unambiguous, custody_valid=True)
        predicates, links = [], []
        if valid and found and unambiguous:
            for o in found:
                t = time.perf_counter()
                link = binding(o, replay, indexed, manifest)
                timings['traceability_seconds'] += time.perf_counter() - t
                t = time.perf_counter()
                result = evaluate(rules[rule_id], o)
                timings['applicability_rule_seconds'] += time.perf_counter() - t
                predicates.append(result.predicate)
                link['applicability_and_predicate'] = result.model_dump(mode='json')
                links.append(link)
        evidence = dict(source_present=bool(found), custody_valid=True, unambiguous=unambiguous,
                        required_source_fields_present=present, predicate_results=predicates)
        classification = classify(dict(action_label=trial['ACTION_STATUS']), evidence)
        success = valid and present and bool(links) and all(
            x['applicability_and_predicate']['predicate_evaluated'] and
            x['applicability_and_predicate']['binding_verified'] for x in links)
        fields = [{f: f in o.original_fields and o.original_fields[f] is not None for f in req['required_fields']}
                  for o in found]
        safe_semantics = []
        for o in found:
            allowed = {'conn': ('proto',), 'dns': ('qtype_name',), 'http': ('method',),
                       'ssl': ('established',), 'quic': ()}[req['family']]
            safe_semantics.append({f:o.original_fields.get(f) for f in allowed})
        outputs.append(dict(SMOKE_ACTION_ID=trial['SMOKE_ACTION_ID'], RULE_ID=rule_id,
            ACTION_STATUS=trial['ACTION_STATUS'], family=req['family'],
            attributed_observation_count=len(found), attributed_record_ids=[o.source_record_id for o in found],
            unambiguous=unambiguous, required_fields=req['required_fields'],
            field_availability=fields, required_fields_present=present, source_semantics=safe_semantics,
            SOURCE_GATE=gate, predicate_results=predicates,
            predicate_status='EVALUATED' if predicates else 'NOT_EVALUATED',
            expected_predicate=next(p['expected_result'] for p in plan(ROOT) if p['SMOKE_ACTION_ID']==trial['SMOKE_ACTION_ID']),
            classification=classification, complete_traceability=bool(success)))
        chains.append(dict(SMOKE_ACTION_ID=trial['SMOKE_ACTION_ID'],
            journal_sha256=EXPECTED, journal_entry_sha256=sha(trial_payload(journal, trial['SMOKE_ACTION_ID'])),
            client_receipt_sha256=trial['client_receipt_sha256'], server_receipt_sha256=trial['server_receipt_sha256'],
            ACTION_STATUS=trial['ACTION_STATUS'], complete=bool(success), links=links,
            reason='COMPLETE' if success else classification['outcome']))
    gates = []
    for rule_id in ('601', '602', '603', '604', '606'):
        pair = [a for a in outputs if a['RULE_ID'] == rule_id]
        failures = [a['SOURCE_GATE'] for a in pair if a['SOURCE_GATE'] != 'PASS']
        gates.append(dict(RULE_ID=rule_id, SOURCE_GATE=failures[0] if failures else 'PASS',
                          actions=pair))
    write('source_results.json', dict(status='FINAL', rules=gates,
        attribution_implementation='campaign_execution.audit.attribute', attribution_executed=True,
        normalization_executed=True, applicability_executed=True, frozen_predicates_executed=True,
        attribution_policy='All frozen metadata matches retained; cross-action ambiguity reported; no predicate filtering',
        attribution_metadata=dict(owned_source='127.0.0.1', owned_destination='127.0.0.1',
            source_ports='Frozen plan and hash-verified journal; values omitted', time_window='start - 2 seconds to end + 12 seconds'),
        sensor_ok_basis='Closed capture exit 0; termination and zero-drop/zero-unprocessed diagnostics verified'))
    write('traceability.json', dict(SMOKE_TRACEABILITY_SUCCESS=sum(c['complete'] for c in chains),
        TOTAL=10, mechanically_valid_actions=8,
        attributable_valid_actions=sum(a['ACTION_STATUS']!='ACTION_FAILED' and a['attributed_observation_count']>0 and a['unambiguous'] for a in outputs),
        source_evaluable_valid_actions=sum(a['classification']['evaluable'] for a in outputs),
        evaluated_valid_actions=sum(a['predicate_status']=='EVALUATED' for a in outputs),
        raw_source_bytes_verified=True, chains=chains,
        denominator_note='10 executed; 8 mechanically valid; invalid Rule-606 actions never count as complete chains'))
    rule606_diagnostics(session, replay, observations, trials, indexed, manifest)
    decision = primary_decision({r['RULE_ID']: r['SOURCE_GATE'] for r in gates}, executed=True, custody_valid=True)
    write('result.json', dict(change_class='EVIDENCE-FIRST SOC PHASE 12D-R2 FINAL POST-CLOSE SOURCE-VISIBILITY RESULT V1',
        completion_status='FINAL_POST_CLOSE_ANALYSIS_COMPLETE', supersedes='historical_custody_blocked/result.json',
        session_id=manifest['session_id'], observed_execution_state=state,
        observed_execution_state_note='Historical collector snapshot preserved verbatim; its pending custody/analysis fields are superseded by this final assessment',
        current_custody_status='VERIFIED_COMPLETED_HUMAN_CUSTODY',
        smoke_actions_executed=10, valid_actions=8, invalid_actions=2, replacements=0,
        invalid_action_ids=['SMOKE-606-POSITIVE','SMOKE-606-NEGATIVE'],
        packets_received=79, packets_dropped=0, packets_not_processed=0,
        DETECTION_EFFICACY='NOT_EVALUATED', PRODUCTION_DETECTION_VALIDITY='NOT_ESTABLISHED',
        NEW_CAPTURE_SESSIONS=0, NEW_SMOKE_ACTIONS=0, EXPERIMENTAL_PROVIDER_CALLS=0,
        ATTACK_EXECUTION=0, CONTAINMENT_ACTIONS=0,
        limitations=['Single smoke pair per rule; no primary trial or efficacy estimate',
                     'Rule 606 mechanically invalid; incidental SNI does not repair action truth',
                     'Authoritative telemetry verification relies on completed human custody'], **decision))
    write('performance.json', dict(**timings, offline_total_wall_seconds=time.monotonic()-started,
        peak_process_rss_mib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024,
        memory_scope='Whole offline Python process including imports; Linux peak RSS',
        capture_duration_included_in_analysis_runtime=False, normalized_records=len(observations)))
    assert all(digest(ROOT / p) == h for p, h in baseline['tracked_baseline'].items())


def trial_payload(journal, aid):
    return next(r['payload'] for r in journal if r['payload']['SMOKE_ACTION_ID'] == aid)


def rule606_diagnostics(session, replay, observations, trials, indexed, manifest):
    commands = json.loads((session / 'resolved_commands.json').read_text())['actions']
    entries = []
    for i, (trial, quic) in enumerate(trials):
        if trial['RULE_ID'] != '606':
            continue
        command = commands[i]
        assert command[0] == 'curl' and '--http3-only' in command
        assert command[command.index('--connect-timeout')+1] == '3'
        client = session / ('journal/' + trial['SMOKE_ACTION_ID'] + '.client.txt')
        assert client.read_text().strip() == 'curl: (28) Connection timed out after 3000 milliseconds'
        assert trial['receipt']['exit_code'] == 28
        assert (session / ('journal/' + trial['SMOKE_ACTION_ID'] + '.server.txt')).stat().st_size == 0
        conn = attribute(dict(trial, family='conn'), observations)
        ssl = attribute(dict(trial, family='ssl'), observations)
        entries.append(dict(SMOKE_ACTION_ID=trial['SMOKE_ACTION_ID'], client_executable='curl',
            command_sha256=trial['command_sha256'], client_receipt_sha256=digest(client),
            mechanical_failure='CLIENT_TIMEOUT', timeout_phase='Client-reported connection timeout at 3000 ms',
            udp_emitted=any(o.original_fields.get('proto')=='udp' and o.original_fields.get('orig_pkts',0)>0 for o in conn),
            connection_counters=[{k:o.original_fields.get(k) for k in
                ('proto','orig_pkts','resp_pkts','orig_bytes','resp_bytes','conn_state')} for o in conn],
            quic_observations=len(quic), quic_server_name_present=[o.original_fields.get('server_name') is not None for o in quic],
            tls_observations=len(ssl), tls_server_name_present=[o.original_fields.get('server_name') is not None for o in ssl],
            tls_established=[o.original_fields.get('established') for o in ssl],
            source_bindings=[binding(o,replay,indexed,manifest) for o in conn+quic+ssl],
            qualifying_server_receipt=False, gate_unchanged='FAIL_ACTION_INVALID'))
    error = (session / 'server/error.log').read_text()
    assert all('[notice]' in line for line in error.splitlines())
    assert (session / 'server/nginx_stdout.txt').stat().st_size == 0
    write('rule606_diagnostics.json', dict(status='CLOSED_EVIDENCE_ONLY', actions=entries,
        diagnostic_file_hashes={n:digest(session/n) for n in
            ('resolved_commands.json','server/error.log','server/nginx_stdout.txt','server/access.log','server/nginx.conf')},
        nginx_diagnostics='Only startup/shutdown notices; empty stdout; no request-specific failure localization',
        conclusion='Curl connection timeout; UDP/QUIC and SNI observed; no responder packets in attributed conn records and no qualifying HTTP server receipt',
        localization_limit='Evidence does not identify why the server did not respond or a particular internal QUIC/TLS failure',
        action_labels_repaired=False, invalid_actions_counted_in_traceability_success=False))


if __name__ == '__main__':
    main()
