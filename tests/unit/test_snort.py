"""Artificial Snort records only; no sensor, packets or provider transport."""
import json
from datetime import datetime, timezone
import pytest
from evidence_first_soc.ingest import ingest_file
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.ir import ObservationStatus


def event(store, tmp_path, obj):
    raw = (json.dumps(obj) + '\n').encode()
    path = tmp_path / 'artificial-snort.jsonl'
    path.write_bytes(raw)
    ref, = ingest_file(path, 'snort', 'test-snort', store)
    assert store.read_raw(ref.raw_record_id) == raw
    return normalize(ref, raw)


def test_snort_mapping_custody_and_epistemics(store, tmp_path):
    obj = dict(timestamp='09/08-12:00:00.123456', seconds=1788886800,
               iface='test0', proto='TCP', src_addr='192.0.2.1', src_port=12345,
               dst_addr='2001:db8::1', dst_port=443, rule='1:42:3', gid=1, sid=42,
               rev=3, action='would_drop', msg='artificial observation',
               service='https', flowstart_time=1788886790, client_bytes=200,
               server_pkts=1, future_field={'opaque': [1, 2]})
    result = event(store, tmp_path, obj)
    assert result.original_fields == obj
    assert result.event_type == 'alert'
    assert result.timestamp == datetime.fromtimestamp(obj['seconds'], timezone.utc)
    assert result.observation_status == ObservationStatus.OBSERVED
    assert result.facts['snort_reported_service'].status == ObservationStatus.OBSERVED
    assert result.facts['sensor_action'].value == 'would_drop'
    assert result.facts['snort_rule'].value == '1:42:3'
    assert len(result.entities) == 2
    assert all(e.kind == 'ip' for e in result.entities)
    for fact in result.facts.values():
        assert obj[fact.source_path[1:]] == fact.value
    assert any('not a maliciousness verdict' in note for note in result.uncertainty)
    assert result == event(store, tmp_path, obj).model_copy(update={
        'raw_reference': result.raw_reference, 'provenance': result.provenance,
        'derivation': result.derivation})


def test_snort_missing_time_and_unknown_record(store, tmp_path):
    result = event(store, tmp_path, {'timestamp': '09/08-12:00:00.000001', 'future': True})
    assert result.timestamp is None
    assert result.event_type == 'unknown'
    assert result.original_fields['future'] is True
    assert any('without guessing' in note for note in result.uncertainty)


@pytest.mark.parametrize('field,value', [
    ('seconds', True), ('seconds', '1788886800'), ('src_addr', 1234),
    ('src_addr', 'invalid'), ('src_port', 65536), ('dst_port', -1),
    ('sid', True), ('msg', {}), ('service', []), ('flowstart_time', 'yesterday'),
])
def test_snort_malformed_fields_rejected_after_custody(store, tmp_path, field, value):
    with pytest.raises(ValueError):
        event(store, tmp_path, {'rule': '1:42:1', field: value})
