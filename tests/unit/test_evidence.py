import json
import pytest
from evidence_first_soc.ingest import ingest_file, RecordError
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.ir import ObservationStatus, Influence, Fact
from evidence_first_soc.case_builder import build_case

@pytest.mark.parametrize("source", ["suricata", "zeek", "sysmon", "wazuh"])
def test_exact_bytes_provenance_and_repeatability(store, fixtures, source):
    path = fixtures / f"{source}.jsonl"
    before = path.read_bytes()
    refs = ingest_file(path, source, "lab", store)
    assert b"".join(store.read_raw(r.raw_record_id) for r in refs) == before
    assert path.read_bytes() == before
    assert ingest_file(path, source, "lab", store) == refs
    for ref in refs:
        assert store.verify(ref.raw_record_id)
        event = normalize(ref, store.read_raw(ref.raw_record_id))
        assert event.original_fields == json.loads(store.read_raw(ref.raw_record_id))
        assert event.provenance.source_event_ids == [ref.raw_record_id]
        assert event.provenance.output_id == event.event_id
        assert event.observation_status == ObservationStatus.OBSERVED
        assert normalize(ref, store.read_raw(ref.raw_record_id)) == event

@pytest.mark.parametrize("payload", [b'{bad}\r\n', b'[]\n', b'{"x":1,"x":2}\n', b'{"x":NaN}\n', b'{"x":1e999}\n', b'\xff\n'])
def test_malformed_preserved(store, tmp_path, payload):
    path = tmp_path / "bad.jsonl"
    path.write_bytes(payload)
    with pytest.raises(RecordError):
        ingest_file(path, "sysmon", "lab", store)
    evidence = list((store.root / "raw").glob("*.bin"))
    assert len(evidence) == 1 and evidence[0].read_bytes() == payload
    assert not list((store.root / "normalized").glob("*.json"))

def test_tamper_detection(store, fixtures):
    ref = ingest_file(fixtures / "suricata.jsonl", "suricata", "lab", store)[0]
    path = store.root / "raw" / (ref.raw_record_id + ".bin")
    path.chmod(0o644)
    path.write_bytes(b"tampered")
    assert not store.verify(ref.raw_record_id)
    with pytest.raises(ValueError):
        store.read_raw(ref.raw_record_id)
    with pytest.raises(ValueError):
        store.reference("../../escape")

def test_taint_and_relationships(store, fixtures):
    refs = ingest_file(fixtures / "sysmon.jsonl", "sysmon", "lab", store)
    events = [normalize(r, store.read_raw(r.raw_record_id)) for r in refs]
    assert events[1].facts["command_line"].influenceability == Influence.ATTACKER_INFLUENCEABLE
    case = build_case(events)
    assert {e.relationship_type for e in case.edges} == {"same_host", "same_process", "parent_process", "process_network_connection", "same_user", "temporal_nearby"}
    ids = {e.event_id for e in events}
    for edge in case.edges:
        assert set(edge.supporting_event_ids) <= ids
        assert edge.derivation.source_event_ids == edge.supporting_event_ids
        assert edge.derivation.output_id == edge.edge_id
        assert edge.observation_status == ObservationStatus.DERIVED_DETERMINISTIC
        assert edge.influenceability == Influence.ATTACKER_INFLUENCEABLE
    parent = next(e for e in case.edges if e.relationship_type == "parent_process")
    assert parent.source_event == events[0].event_id and parent.target_event == events[1].event_id
    assert case.graph().number_of_edges() == len(case.edges)
    assert build_case(list(reversed(events))) == case

def test_epistemic_distinction():
    assert len(ObservationStatus) == 5
    inferred = Fact(value="possible intent", source_path="future-claim", status=ObservationStatus.MODEL_INFERENCE)
    assert inferred.status != ObservationStatus.OBSERVED

@pytest.mark.parametrize("source", ["suricata", "zeek", "sysmon", "wazuh"])
def test_fact_paths_resolve_to_original(store, fixtures, source):
    for ref in ingest_file(fixtures / f"{source}.jsonl", source, "lab", store):
        event = normalize(ref, store.read_raw(ref.raw_record_id))
        for fact in event.facts.values():
            value = event.original_fields
            for part in fact.source_path.lstrip("/").split("/"):
                value = value[part]
            assert value == fact.value

def test_no_cross_sensor_or_pid_only_correlation(store, fixtures, tmp_path):
    from evidence_first_soc.correlation import correlate
    one = ingest_file(fixtures / "sysmon.jsonl", "sysmon", "one", store)
    two = ingest_file(fixtures / "sysmon.jsonl", "sysmon", "two", store)
    a = normalize(one[0], store.read_raw(one[0].raw_record_id))
    b = normalize(two[0], store.read_raw(two[0].raw_record_id))
    assert correlate([a, b]) == []
    obj = {"EventID": 1, "Computer": "host", "EventData": {"ProcessId": 12}}
    path = tmp_path / "pid.jsonl"
    path.write_text(json.dumps(obj) + '\n' + json.dumps(obj) + '\n')
    refs = ingest_file(path, "sysmon", "lab", store)
    assert refs[0].raw_record_id != refs[1].raw_record_id
    events = [normalize(r, store.read_raw(r.raw_record_id)) for r in refs]
    assert all(e.timestamp is None for e in events)
    assert {e.relationship_type for e in correlate(events)} == {"same_host"}

@pytest.mark.parametrize("timestamp", ["garbage", "2026-01-01T00:00:00", True])
def test_invalid_times_reject_normalization(store, tmp_path, timestamp):
    path = tmp_path / "bad-time.jsonl"
    path.write_text(json.dumps({"timestamp": timestamp, "event_type": "alert"})+'\n')
    ref = ingest_file(path, "suricata", "lab", store)[0]
    with pytest.raises(ValueError):
        normalize(ref, store.read_raw(ref.raw_record_id))
    assert store.verify(ref.raw_record_id)

def test_unknown_fields_and_event(store, tmp_path):
    path = tmp_path / "unknown.jsonl"
    path.write_text('{"event_type":"future","new":{"command":"untrusted"}}\n')
    ref = ingest_file(path, "suricata", "lab", store)[0]
    event = normalize(ref, store.read_raw(ref.raw_record_id))
    assert event.event_type == "unknown" and event.parser_confidence == 0
    assert event.original_fields["new"]["command"] == "untrusted"
