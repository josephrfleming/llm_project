"""SYNTHETIC native Tracee inputs; no live archives, helpers or collectors."""
import json
from pathlib import Path
import shutil

import pytest
from evidence_first_soc.cli import main
from evidence_first_soc.endpoint_v1.adapter import Observation, trace_raw


def record(rv=0, **updates):
    row = dict(eventName='openat', timestamp=1700000000000000000,
               hostProcessId=123, hostThreadId=123, processEntityId=456,
               threadEntityId=456, threadStartTime=1699999999000000000,
               argsNum=4, returnValue=rv, args=[
                   dict(name='dirfd', type='int32', value=-100),
                   dict(name='pathname', type='string', value='/synthetic/inert'),
                   dict(name='flags', type='int32', value=0),
                   dict(name='mode', type='uint16', value=0)])
    row.update(updates)
    return row


def ingest(tmp_path, capsys, rows):
    source = tmp_path / 'synthetic.jsonl'
    source.write_text(''.join(json.dumps(r) + '\n' for r in rows))
    scope = tmp_path / 'scope.json'
    scope.write_text(json.dumps(dict(host='synthetic-host', boot='synthetic-boot',
        collector='synthetic-tracee', sensor='synthetic-sensor', capture='synthetic-capture')))
    args = ['--data-dir', str(tmp_path / 'store'), 'endpoint']
    assert main(args + ['ingest', str(source), '--source', 'tracee', '--scope', str(scope)]) == 0
    output = json.loads(capsys.readouterr().out)
    return args, Path(output['manifest']), output['result']


def evaluate(tmp_path, capsys, args, manifest, source):
    claims = tmp_path / 'claims.json'
    claims.write_text(json.dumps([dict(predicate='OPEN_RETURNED_FD', record_id=o['source_record_id'],
        process_ref=o['process_ref'], operation_id=o['operation_id']) for o in source['observations']]))
    assert main(args + ['evaluate', str(manifest), '--claims', str(claims)]) == 0
    return json.loads(capsys.readouterr().out)


def test_success_error_recovery_replay_and_no_actions(tmp_path, capsys):
    args, manifest, source = ingest(tmp_path, capsys, [record(0), record(-13, timestamp=1700000000000000001)])
    output = evaluate(tmp_path, capsys, args, manifest, source)
    results = {r['return_value']: r for r in output['result']['results']}
    assert results[0]['status'] == 'SUPPORTED'  # Descriptor zero is valid.
    assert results[-13]['status'] == 'REFUTED'
    assert not output['result']['alerts'] and not output['result']['response_actions']
    assert output['result']['routing'] == 'NOT_IMPLEMENTED_FOR_ENDPOINT'
    for obj in source['observations']:
        o = Observation.model_validate(obj)
        raw = trace_raw(o, manifest.parent)
        assert json.loads(raw)['returnValue'] == o.return_value
        original = (tmp_path / 'synthetic.jsonl').read_bytes()
        assert raw == original[o.raw.byte_offset:o.raw.byte_offset + o.raw.byte_length]
    before = Path(output['manifest']).read_bytes()
    again = evaluate(tmp_path, capsys, args, manifest, source)
    assert again == output and Path(output['manifest']).read_bytes() == before
    # A moved bundle remains self-contained; replay doesn't read the original.
    moved = tmp_path / 'moved'
    shutil.copytree(manifest.parent, moved)
    (tmp_path / 'synthetic.jsonl').unlink()
    assert main(args + ['replay', str(moved / Path(output['manifest']).name)]) == 0
    replayed = json.loads(capsys.readouterr().out)
    assert replayed['verified'] and replayed['result'] == output['result']
    assert not (tmp_path / 'store/routing').exists()


@pytest.mark.parametrize('change', [
    {'returnValue': None}, {'returnValue': False}, {'returnValue': '3'},
    {'args': [], 'argsNum': 0}, {'timestamp': None}, {'threadEntityId': None},
    {'processEntityId': None}, {'returnValue': -4}, {'returnValue': -512},
    {'eventName': 'security_file_open'}, {'eventName': 'future_event'},
])
def test_required_evidence_missing_malformed_or_incomplete(tmp_path, capsys, change):
    args, manifest, source = ingest(tmp_path, capsys, [record(**change)])
    output = evaluate(tmp_path, capsys, args, manifest, source)
    assert output['result']['results'][0]['status'] == 'INSUFFICIENT'


@pytest.mark.parametrize('returns', [(3, -2), (3, 4)])
def test_conflicting_same_operation_not_resolved(tmp_path, capsys, returns):
    args, manifest, source = ingest(tmp_path, capsys, [record(rv) for rv in returns])
    output = evaluate(tmp_path, capsys, args, manifest, source)
    assert all(r['status'] == 'INSUFFICIENT' and r['conflict'] for r in output['result']['results'])


@pytest.mark.parametrize('target', ['raw', 'locator', 'result', 'claim', 'scope'])
def test_tampering_rejected(tmp_path, capsys, target):
    args, manifest, source = ingest(tmp_path, capsys, [record(8)])
    output = evaluate(tmp_path, capsys, args, manifest, source)
    path = Path(output['manifest'])
    if target == 'raw':
        path = manifest.parent / 'source.jsonl'
        path.chmod(0o600)
        path.write_text('{}\n')
    else:
        value = json.loads(path.read_bytes())
        if target == 'locator':
            value['input']['observations'][0]['raw']['byte_offset'] += 1
        elif target == 'scope':
            value['input']['scope']['boot'] = 'other'
        elif target == 'claim':
            value['claims'][0]['process_ref'] = 'wrong'
        else:
            value['results'][0]['status'] = 'REFUTED'
        path.chmod(0o600)
        path.write_text(json.dumps(value))
    assert main(args + ['replay', output['manifest']]) == 1
    captured = capsys.readouterr()
    assert not captured.out and 'replay mismatch' in captured.err


def test_unsupported_source_rules_and_predicate(tmp_path, capsys):
    args, manifest, source = ingest(tmp_path, capsys, [record()])
    for extra in (['ingest', 'unused', '--source', 'sysmon', '--scope', 'unused'],
                  ['evaluate', str(manifest), '--claims', 'unused', '--rules', 'powershell.yml']):
        with pytest.raises(SystemExit) as exc:
            main(args + extra)
        assert exc.value.code == 2
    capsys.readouterr()
    claims = tmp_path / 'claims.json'
    claims.write_text(json.dumps([dict(predicate='AUTHORIZED_EXECUTION', record_id='x', process_ref='x', operation_id='x')]))
    assert main(args + ['evaluate', str(manifest), '--claims', str(claims)]) == 1
    assert 'OPEN_RETURNED_FD' in capsys.readouterr().err


def test_missing_scope_and_unknown_record_rejected(tmp_path, capsys):
    args, manifest, source = ingest(tmp_path, capsys, [record()])
    scope = tmp_path / 'incomplete-scope.json'
    scope.write_text('{"host":"synthetic"}')
    assert main(args + ['ingest', str(tmp_path / 'synthetic.jsonl'), '--source', 'tracee', '--scope', str(scope)]) == 1
    capsys.readouterr()
    claims = tmp_path / 'claims.json'
    claims.write_text(json.dumps([dict(predicate='OPEN_RETURNED_FD', record_id='unknown', process_ref='x', operation_id='x')]))
    assert main(args + ['evaluate', str(manifest), '--claims', str(claims)]) == 1
    assert 'unknown source record' in capsys.readouterr().err


@pytest.mark.parametrize('defect', ['absent_return', 'symbolic_flags', 'wrong_process', 'wrong_operation', 'identity_collision'])
def test_required_binding_failures(tmp_path, capsys, defect):
    row = record(7)
    if defect == 'absent_return':
        row.pop('returnValue')
    if defect == 'symbolic_flags':
        row['args'][2]['value'] = 'O_RDONLY'
    rows = [row]
    if defect == 'identity_collision':
        rows.append(record(7, timestamp=1700000000000000001, threadStartTime=1699999998000000000))
    args, manifest, source = ingest(tmp_path, capsys, rows)
    observation = source['observations'][0]
    claim = dict(predicate='OPEN_RETURNED_FD', record_id=observation['source_record_id'],
                 process_ref=observation['process_ref'], operation_id=observation['operation_id'])
    if defect == 'wrong_process':
        claim['process_ref'] = 'other'
    if defect == 'wrong_operation':
        claim['operation_id'] = 'other'
    path = tmp_path / 'claims.json'
    path.write_text(json.dumps([claim]))
    assert main(args + ['evaluate', str(manifest), '--claims', str(path)]) == 0
    assert json.loads(capsys.readouterr().out)['result']['results'][0]['status'] == 'INSUFFICIENT'
