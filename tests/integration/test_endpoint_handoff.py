"""Synthetic completed inbox segments only. All mutations stay under tmp_path."""
import hashlib
import json
import os
from pathlib import Path

import pytest
from evidence_first_soc.cli import main
from evidence_first_soc.endpoint_v1 import handoff
from evidence_first_soc.storage import Store
from test_endpoint_cli import record

RULE = Path(__file__).parents[1] / 'fixtures/endpoint-routing/watchlist.json'


def approved(**updates):
    source = dict(source_id='synthetic-source', source='tracee',
        source_profile=handoff.PROFILE, host='synthetic-guest', boot='synthetic-boot',
        collector_session='synthetic-session', sensor='synthetic-sensor')
    source.update(updates)
    return source


def setup(tmp_path, sources=None):
    inbox = tmp_path / 'inbox'; inbox.mkdir()
    config = tmp_path / 'operator.json'
    config.write_text(json.dumps(dict(schema_version='endpoint-inbox-config/1.0.0', sources=sources or [approved()])))
    rule = tmp_path / 'rule.json'; rule.write_bytes(RULE.read_bytes())
    args = ['--data-dir', str(tmp_path / 'store'), 'endpoint-handoff', 'accept', str(inbox),
            '--config', str(config), '--rules', str(rule)]
    return inbox, args


def segment(inbox, name='synthetic-001', rows=None, source_config=None, ready=True, **updates):
    source = source_config or approved()
    row = record(5); row['args'][1]['value'] = '/lab/efs-demo/protected.txt'
    raw = ''.join(json.dumps(r) + '\n' for r in (rows or [row])).encode()
    root = inbox / (name + '.partial'); root.mkdir()
    (root / 'tracee.jsonl').write_bytes(raw)
    manifest = dict(schema_version='endpoint-segment/1.0.0', publication='COMPLETE',
        source_id=source['source_id'], source=source['source'], source_profile=source['source_profile'],
        boot=source['boot'], collector_session=source['collector_session'], segment_id=name,
        file='tracee.jsonl', byte_length=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
        record_count=raw.count(b'\n'))
    manifest.update(updates)
    (root / 'manifest.json').write_text(json.dumps(manifest))
    if ready:
        final = inbox / (name + '.ready'); root.rename(final); root = final
    return root, manifest


def invoke(args, capsys, expected=0, extra=()):
    assert main(args + list(extra)) == expected
    out = capsys.readouterr()
    assert not out.err, out.err
    return json.loads(out.out)


def test_completed_segments_explanations_replay_and_redelivery(tmp_path, capsys):
    inbox, args = setup(tmp_path)
    r = record(0); r['args'][1]['value'] = '/lab/efs-demo/protected.txt'
    segment(inbox, rows=[r, r])
    segment(inbox, 'synthetic-002')
    result = invoke(args, capsys)
    assert [e['status'] for e in result['entries']] == ['ACCEPTED', 'ACCEPTED']
    assert result['response_actions'] == []
    ids = []
    for entry in result['entries']:
        accepted, routed = handoff.replay_acceptance(entry['acceptance'])
        assert accepted.approved_source.host == 'synthetic-guest'
        assert routed['input']['scope']['capture'].endswith(accepted.segment.segment_id)
        assert routed['input']['scope']['collector'] == 'synthetic-session'
        assert routed['response_actions'] == []
        ids.extend(entry['candidate_ids'])
        for cid in entry['candidate_ids']:
            assert main(args[:2] + ['candidate', 'explain', cid]) == 0
            shown = json.loads(capsys.readouterr().out)
            assert shown['routing_decision'] == 'INVESTIGATE'
            assert shown['outcome_claim']['status'] == 'SUPPORTED'
            assert shown['provenance'][0]['scope']['boot'] == 'synthetic-boot'
        assert main(args[:2] + ['endpoint-handoff', 'replay', entry['acceptance']]) == 0
        assert json.loads(capsys.readouterr().out)['verified']
        assert main(args[:2] + ['endpoint', 'replay', entry['routing_manifest']]) == 0
        assert json.loads(capsys.readouterr().out)['result'] == routed
    assert len(set(ids)) == 3  # Equal physical records remain distinct; segments remain distinct.
    before = {p: p.read_bytes() for p in (tmp_path / 'store/candidates').glob('*.json')}
    again = invoke(args, capsys)
    assert all(e['status'] == 'DUPLICATE' for e in again['entries'])
    assert {p: p.read_bytes() for p in before} == before
    assert sorted(ids) == sorted(cid for e in again['entries'] for cid in e['candidate_ids'])
    assert len(list(inbox.iterdir())) == 2


def test_conflicting_redelivery_and_changed_rule(tmp_path, capsys):
    inbox, args = setup(tmp_path)
    root, _ = segment(inbox)
    first = invoke(args, capsys)['entries'][0]
    rule = Path(args[-1]); policy = json.loads(rule.read_bytes())
    policy['watchlisted_pathnames'] = ['/lab/efs-demo/other.txt']; rule.write_text(json.dumps(policy))
    changed = invoke(args, capsys)['entries'][0]
    assert changed['status'] == 'ACCEPTED' and changed['acceptance'] != first['acceptance']
    assert changed['candidate_ids'] != first['candidate_ids'] and not changed['case_ids']
    handoff.replay_acceptance(first['acceptance'])
    r = record(-2)
    raw = (json.dumps(r) + '\n').encode(); (root / 'tracee.jsonl').write_bytes(raw)
    value = json.loads((root / 'manifest.json').read_bytes())
    value.update(byte_length=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    (root / 'manifest.json').write_text(json.dumps(value))
    conflict = invoke(args, capsys, 1)['entries'][0]
    assert conflict['status'] == 'CONFLICT'
    handoff.replay_acceptance(first['acceptance'])


@pytest.mark.parametrize('update', [dict(sha256='0'*64), dict(byte_length=1), dict(record_count=2),
    dict(source_profile='sysmon'), dict(source='sysmon'), dict(boot='unapproved'),
    dict(collector_session='unapproved'), dict(file='../escape'), dict(publication='PARTIAL'),
    dict(extra='inert'), dict(byte_length=True)])
def test_manifest_rejections(tmp_path, capsys, update):
    inbox, args = setup(tmp_path); segment(inbox, **update)
    result = invoke(args, capsys, 1)
    assert result['entries'][0]['status'] == 'REJECTED'
    assert not list((tmp_path / 'store').rglob('*.accepted.json'))
    assert not (tmp_path / 'store/endpoint').exists()


def test_incomplete_publication(tmp_path, capsys):
    inbox, args = setup(tmp_path)
    root, _ = segment(inbox, ready=False)
    assert invoke(args, capsys)['entries'][0]['status'] == 'INCOMPLETE'
    assert not (tmp_path / 'store/endpoint').exists()
    root.rename(inbox / 'synthetic-001.ready')
    assert invoke(args, capsys)['entries'][0]['status'] == 'ACCEPTED'


@pytest.mark.parametrize('field', ['boot', 'collector_session'])
def test_approved_scope_boundaries(tmp_path, capsys, field):
    original, other = approved(), approved(**{field: 'synthetic-other'})
    inbox, args = setup(tmp_path, [original, other]); root, _ = segment(inbox)
    first = invoke(args, capsys)['entries'][0]
    manifest = json.loads((root / 'manifest.json').read_bytes()); manifest[field] = other[field]
    (root / 'manifest.json').write_text(json.dumps(manifest))
    second = invoke(args, capsys)['entries'][0]
    assert second['status'] == 'ACCEPTED' and first['segment_key'] != second['segment_key']
    assert first['candidate_ids'] != second['candidate_ids']
    a, one = handoff.replay_acceptance(first['acceptance'])
    b, two = handoff.replay_acceptance(second['acceptance'])
    assert one['input']['scope'] != two['input']['scope']
    assert one['candidates'][0]['observed_operation']['process_ref'] != two['candidates'][0]['observed_operation']['process_ref']


@pytest.mark.parametrize('kind', ['file_symlink', 'manifest_symlink', 'directory_symlink', 'hardlink', 'fifo', 'ancestor_symlink'])
def test_unsafe_files_and_links(tmp_path, capsys, kind):
    inbox, args = setup(tmp_path); root, _ = segment(inbox)
    if kind == 'ancestor_symlink':
        alias = tmp_path / 'alias'; alias.symlink_to(inbox, target_is_directory=True)
        args[4] = str(alias)
        assert main(args) == 1
        assert capsys.readouterr().err
        return
    if kind == 'directory_symlink':
        destination = tmp_path / 'elsewhere'; root.rename(destination); root.symlink_to(destination, target_is_directory=True)
    else:
        file = root / ('manifest.json' if kind == 'manifest_symlink' else 'tracee.jsonl')
        original = file.read_bytes(); file.unlink()
        if kind == 'fifo': os.mkfifo(file)
        else:
            target = tmp_path / 'outside'; target.write_bytes(original)
            if kind == 'hardlink': os.link(target, file)
            else: file.symlink_to(target)
    result = invoke(args, capsys, 1)
    assert result['entries'][0]['status'] == 'REJECTED'
    assert not list((tmp_path / 'store').rglob('*.accepted.json'))


@pytest.mark.parametrize('limit,status', [('--max-segment-records', 'REJECTED'),
    ('--max-batch-records', 'DEFERRED'), ('--max-segment-bytes', 'REJECTED'),
    ('--max-batch-bytes', 'DEFERRED')])
def test_limits(tmp_path, capsys, limit, status):
    inbox, args = setup(tmp_path); segment(inbox, rows=[record(), record()])
    result = invoke(args, capsys, int(status == 'REJECTED'), [limit, '1'])
    assert result['entries'][0]['status'] == status
    assert not list((tmp_path / 'store').rglob('*.accepted.json'))
    assert (inbox / 'synthetic-001.ready/tracee.jsonl').is_file()


def test_segment_discovery_and_batch_limits(tmp_path, capsys):
    inbox, args = setup(tmp_path); _, manifest = segment(inbox); segment(inbox, 'synthetic-002')
    result = invoke(args, capsys, extra=['--max-inbox-entries', '1'])
    assert result['entries'][0]['status'] == 'DEFERRED' and result['segment_attempts'] == 0
    result = invoke(args, capsys, extra=['--max-segments', '1'])
    assert [e['status'] for e in result['entries']] == ['ACCEPTED', 'DEFERRED']
    result = invoke(args, capsys, extra=['--max-batch-bytes', str(manifest['byte_length'])])
    assert [e['status'] for e in result['entries']] == ['DUPLICATE', 'DEFERRED']
    assert result['source_bytes_read'] <= manifest['byte_length']


@pytest.mark.parametrize('point', ['source.jsonl', 'manifest.json', '.rule.json', 'candidate_', '.accepted.json'])
def test_persistence_failure_and_recovery(tmp_path, capsys, monkeypatch, point):
    inbox, args = setup(tmp_path); root, _ = segment(inbox)
    original = handoff.publish
    def fail(path, raw):
        name = Path(path).name
        if name == point or name.endswith(point) or name.startswith(point):
            raise OSError('synthetic injected persistence failure')
        return original(path, raw)
    with monkeypatch.context() as patch:
        patch.setattr(handoff, 'publish', fail)
        result = invoke(args, capsys, 1)
    assert result['entries'][0]['status'] == 'FAILED'
    assert not list((tmp_path / 'store').rglob('*.accepted.json'))
    assert list((tmp_path / 'store').rglob('reservation.json'))
    assert (root / 'tracee.jsonl').exists()
    repaired = invoke(args, capsys)['entries'][0]
    assert repaired['status'] == 'ACCEPTED' and repaired['reservation_reused']
    handoff.replay_acceptance(repaired['acceptance'])
    assert invoke(args, capsys)['entries'][0]['status'] == 'DUPLICATE'


def test_atomic_publish_failure_does_not_poison_final(tmp_path, monkeypatch):
    path = tmp_path / 'artifact'
    with monkeypatch.context() as patch:
        patch.setattr(handoff.os, 'fsync', lambda _: (_ for _ in ()).throw(OSError('synthetic fsync failure')))
        with pytest.raises(OSError): handoff.publish(path, b'complete')
    assert not path.exists()
    handoff.publish(path, b'complete'); handoff.publish(path, b'complete')
    with pytest.raises(ValueError, match='conflict'): handoff.publish(path, b'different')
    assert path.read_bytes() == b'complete'


@pytest.mark.parametrize('target', ['manifest', 'config', 'reservation', 'source', 'rule', 'receipt'])
def test_acceptance_replay_tampering(tmp_path, capsys, target):
    inbox, args = setup(tmp_path); segment(inbox)
    accepted = invoke(args, capsys)['entries'][0]; receipt = Path(accepted['acceptance'])
    value = json.loads(receipt.read_bytes()); source = Path(accepted['routing_manifest']).parent
    if target == 'manifest': path = receipt.parent / 'producer-manifest.json'
    elif target == 'config': path = receipt.parent.parent / 'configs' / (value['config_sha256'] + '.json')
    elif target == 'reservation': path = receipt.parent / 'reservation.json'
    elif target == 'source': path = source / 'source.jsonl'
    elif target == 'rule': path = source / (value['routing_id'] + '.rule.json')
    else: path = receipt
    path.chmod(0o600); path.write_bytes(path.read_bytes() + b' ' if target != 'receipt' else b'{}')
    if target == 'reservation':
        path.write_text('{}')  # A harmless JSON whitespace change is not semantic tampering here.
    assert main(args[:2] + ['endpoint-handoff', 'replay', str(receipt)]) == 1
    assert capsys.readouterr().err


def test_verified_byte_snapshot_used_even_if_inbox_changes(tmp_path, capsys, monkeypatch):
    inbox, args = setup(tmp_path); root, _ = segment(inbox)
    raw = (root / 'tracee.jsonl').read_bytes()
    original = handoff.persist
    def change_after_verification(*values):
        (root / 'tracee.jsonl').write_bytes(b'not the verified bytes\n')
        return original(*values)
    monkeypatch.setattr(handoff, 'persist', change_after_verification)
    entry = invoke(args, capsys)['entries'][0]
    accepted, result = handoff.replay_acceptance(entry['acceptance'])
    assert (Path(entry['routing_manifest']).parent / 'source.jsonl').read_bytes() == raw


def test_strict_config_policy_and_limits(tmp_path, capsys):
    inbox, args = setup(tmp_path); segment(inbox)
    for extra in (['--max-segments', '0'], ['--max-batch-records', '10001']):
        assert main(args + extra) == 1; assert capsys.readouterr().err
    rule = Path(args[-1]); policy = json.loads(rule.read_bytes()); policy['operation'] = 'read'
    rule.write_text(json.dumps(policy))
    assert main(args) == 1; assert capsys.readouterr().err
    rule.write_bytes(RULE.read_bytes())
    config = Path(args[-3]); value = json.loads(config.read_bytes()); value['sources'].append(value['sources'][0])
    config.write_text(json.dumps(value))
    assert main(args) == 1; assert capsys.readouterr().err
    assert not list((tmp_path / 'store').rglob('*.accepted.json'))


def test_failed_reads_charge_batch_and_false_counts_never_ingest(tmp_path, capsys):
    inbox, args = setup(tmp_path)
    _, first = segment(inbox, byte_length=1)
    segment(inbox, 'synthetic-002')
    result = invoke(args, capsys, 1, ['--max-batch-bytes', '1'])
    assert [e['status'] for e in result['entries']] == ['REJECTED', 'DEFERRED']
    assert result['source_byte_budget_charged'] == 1
    assert not list((tmp_path / 'store').rglob('*.accepted.json'))
    # False record counts cannot get more records routed than the declared allowance.
    root = inbox / 'synthetic-001.ready'
    raw = (root / 'tracee.jsonl').read_bytes() * 2
    (root / 'tracee.jsonl').write_bytes(raw)
    first.update(byte_length=len(raw), sha256=hashlib.sha256(raw).hexdigest(), record_count=1)
    (root / 'manifest.json').write_text(json.dumps(first))
    result = invoke(args, capsys, 1, ['--max-batch-records', '1'])
    assert [e['status'] for e in result['entries']] == ['REJECTED', 'DEFERRED']
    assert not (tmp_path / 'store/endpoint').exists()


def test_interrupted_attempt_can_resume_without_poisoned_output(tmp_path, capsys, monkeypatch):
    inbox, args = setup(tmp_path); segment(inbox)
    original = handoff.publish
    class SyntheticInterruption(BaseException): pass
    def interrupt(path, raw):
        if Path(path).name.endswith('.rule.json'):
            raise SyntheticInterruption()
        original(path, raw)
    with monkeypatch.context() as patch:
        patch.setattr(handoff, 'publish', interrupt)
        with pytest.raises(SyntheticInterruption): main(args)
    capsys.readouterr()
    assert not list((tmp_path / 'store').rglob('*.accepted.json'))
    assert list((tmp_path / 'store').rglob('reservation.json'))
    entry = invoke(args, capsys)['entries'][0]
    assert entry['status'] == 'ACCEPTED' and entry['reservation_reused']
    handoff.replay_acceptance(entry['acceptance'])


def test_conflict_reservation_survives_failed_attempt(tmp_path, capsys, monkeypatch):
    inbox, args = setup(tmp_path); root, manifest = segment(inbox)
    original = handoff.publish
    def fail(path, raw):
        if Path(path).name == 'source.jsonl': raise OSError('synthetic failure')
        original(path, raw)
    with monkeypatch.context() as patch:
        patch.setattr(handoff, 'publish', fail)
        assert invoke(args, capsys, 1)['entries'][0]['status'] == 'FAILED'
    raw = (json.dumps(record(-13)) + '\n').encode(); (root / 'tracee.jsonl').write_bytes(raw)
    manifest.update(byte_length=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    (root / 'manifest.json').write_text(json.dumps(manifest))
    assert invoke(args, capsys, 1)['entries'][0]['status'] == 'CONFLICT'
    assert not list((tmp_path / 'store').rglob('*.accepted.json'))


def test_store_lock_is_nonblocking(tmp_path, capsys):
    inbox, args = setup(tmp_path); segment(inbox)
    Store(tmp_path / 'store')
    root = tmp_path / 'store/endpoint-handoff'; root.mkdir()
    with (root / '.lock').open('a+b') as lock:
        handoff.fcntl.flock(lock, handoff.fcntl.LOCK_EX | handoff.fcntl.LOCK_NB)
        assert main(args) == 1
        assert 'store lock' in capsys.readouterr().err
    assert invoke(args, capsys)['entries'][0]['status'] == 'ACCEPTED'


def test_handoff_schemas_and_saved_synthetic_fixtures():
    import jsonschema
    root = Path(__file__).parents[2]
    for name, model in [('endpoint_inbox_config', handoff.Configuration),
        ('endpoint_segment', handoff.Segment), ('endpoint_handoff_limits', handoff.Limits),
        ('endpoint_segment_acceptance', handoff.Acceptance)]:
        schema = json.loads((root / 'schemas' / (name + '.schema.json')).read_bytes())
        assert schema == model.model_json_schema()
        jsonschema.Draft202012Validator.check_schema(schema)
    fixtures = root / 'tests/fixtures/endpoint-handoff'
    config = handoff.Configuration.model_validate_json((fixtures / 'operator-config.json').read_bytes())
    for path in fixtures.glob('*.ready'):
        segment = handoff.Segment.model_validate_json((path / 'manifest.json').read_bytes())
        handoff.bind_source(segment, config)
        raw = (path / segment.file).read_bytes()
        assert (len(raw), handoff.digest(raw), raw.count(b'\n')) == (segment.byte_length, segment.sha256, segment.record_count)
