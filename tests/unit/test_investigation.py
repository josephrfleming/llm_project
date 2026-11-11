import json
import socket
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
import pytest
from evidence_first_soc.ingest import ingest_file
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.storage import Store
from evidence_first_soc.temporal_graph.builder import build
from evidence_first_soc.temporal_graph.cases import build_cases, THRESHOLD
from evidence_first_soc.temporal_graph.hypotheses import derive
from evidence_first_soc.model_eval.packet import packet, baseline, canonical
from evidence_first_soc.investigation import investigate
from evidence_first_soc.investigation.context import select, ContextIndex
from evidence_first_soc.investigation.models import Budget, ClaimNode
from evidence_first_soc.investigation.broker import EvidenceBroker
from evidence_first_soc.investigation.validation import validate_claim, validate_graph
from evidence_first_soc.investigation.view import disclosure, context_explain, render

NAMES = ('clear_sequence', 'missing_link', 'competing', 'request_only', 'weakening', 'clock_ambiguity')


def fixture(name, tmp_path):
    store = Store(tmp_path / name)
    path = 'tests/fixtures/phase4/evaluation_capability_' + name + '.jsonl'
    with patch('evidence_first_soc.ingest.now', return_value=datetime(2026, 9, 7, tzinfo=timezone.utc)):
        refs = ingest_file(path, 'sysmon', 'lab', store)
    graph = build([normalize(r, store.read_raw(r.raw_record_id)) for r in refs], store=store)
    case = sorted(build_cases(graph), key=lambda c: (-len(c.member_event_ids), c.case_id))[0]
    return store, graph, case, derive(graph, case)


@pytest.mark.parametrize('name', NAMES)
def test_frozen_replay_and_raw_traceback(name, tmp_path):
    with patch.object(socket.socket, 'connect', side_effect=AssertionError('provider/network forbidden')):
        store, graph, case, hs = fixture(name, tmp_path)
        p = packet(graph, case, hs, store)
        frozen = Path('experiments/phase4b/authorization_preflight_v1/cases/evaluation_capability_' + name)
        assert canonical(p) == (frozen / 'packet.json').read_bytes()
        assert canonical(baseline(p)) == (frozen / 'baseline.json').read_bytes()
        envelope, suggestions, claims, validation = investigate(graph, case, hs, store)
        assert validation['evidentially_valid']
        assert investigate(graph, case, hs, store) == (envelope, suggestions, claims, validation)
        assert THRESHOLD == 4
        assert not set(envelope.contextual_event_ids) & set(case.member_event_ids)
        assert len(envelope.contextual_event_ids) == (1 if name in ('missing_link', 'clock_ambiguity') else 0)
        broker = EvidenceBroker(graph, case, envelope, store, raw_permitted=True)
        for e in graph.events:
            expected = 'AVAILABLE' if e.event_id in case.member_event_ids else 'AVAILABLE_CONTEXT_ONLY'
            assert broker.retrieve('event_id', e.event_id).state == expected
            raw = broker.retrieve('raw_record_id', e.raw_reference.raw_record_id, level=5)
            assert raw.state == expected
            assert raw.material[0]['raw_utf8'].encode() == store.read_raw(e.raw_reference.raw_record_id)
            assert broker.retrieve('provenance', e.raw_reference.model_dump(mode='json')).state == expected
            for level in (3, 4, 5):
                assert disclosure(level, graph, case, hs, envelope, suggestions, broker, e.event_id)['response']['state'] == expected
        assert all(n.origin == 'DETERMINISTIC' for n in claims.nodes)
        assert 'NEXT EVIDENCE TO CHECK' in render(graph, case, hs, envelope, suggestions)
        if name == 'missing_link':
            entry, = envelope.entries
            assert list(entry.pair_scores.values()) == [3]
            assert 'BELOW_GROUPING_THRESHOLD' in entry.nonmembership_reasons
            assert {'NEAR_GROUPING_THRESHOLD', 'EXTERNAL_EDGE_TO_CASE', 'EXPECTED_EVIDENCE_FOR_HYPOTHESIS'} <= set(entry.retrieval_reasons)
            assert len(entry.edge_ids) == 2
            assert any(s.evidence_category == 'NETWORK_OBSERVATION' and s.existing_contextual_candidates == (entry.event_id,) for s in suggestions)
        if name == 'clock_ambiguity':
            entry, = envelope.entries
            assert 'CLOCK_ORDER_UNRESOLVED' in entry.nonmembership_reasons
            assert not entry.edge_ids
            from evidence_first_soc.temporal_graph.time import compare
            assert compare(entry.clock_scope, dict(graph.times)[case.member_event_ids[0]]) == 'ORDER_UNRESOLVED'
            processes = [n for n in graph.nodes if n.node_type.value == 'PROCESS']
            assert len(processes) == 2 and len({n.node_id for n in processes}) == 2
            assert any(s.evidence_category == 'CLOCK_CALIBRATION' for s in suggestions)


def test_budget_and_nonmember_retrieval(tmp_path):
    store, graph, case, hs = fixture('missing_link', tmp_path)
    env = select(graph, case, hs, budget=Budget(maximum_events=0))
    assert not env.contextual_event_ids and len(env.deferred_event_ids) == 1
    eid = env.deferred_event_ids[0]
    assert context_explain(case, env, eid)['display_state'] == 'DEFERRED_BY_BUDGET'
    assert EvidenceBroker(graph, case, env, store).retrieve('event_id', eid).state == 'AVAILABLE_CONTEXT_ONLY'
    assert select(graph, case, hs, budget=Budget(maximum_per_category=0)).deferred_event_ids == (eid,)
    assert select(graph, case, hs, index=ContextIndex(graph)) == select(graph, case, hs)


def test_broker_states_and_no_paths(tmp_path):
    store, graph, case, hs = fixture('missing_link', tmp_path)
    env = select(graph, case, hs)
    b = EvidenceBroker(graph, case, env, store)
    eid = case.member_event_ids[0]
    assert b.retrieve('event_id', eid, snapshot_id='other').state == 'NOT_IN_SNAPSHOT'
    assert b.retrieve('event_id', 'missing').state == 'NOT_FOUND'
    assert b.retrieve('raw_record_id', '/etc/passwd', level=5).state == 'NOT_PERMITTED'
    assert b.retrieve('path', '/etc/passwd').state == 'NOT_PERMITTED'
    assert EvidenceBroker(graph, case, env, store, permitted=False).retrieve('event_id', eid).state == 'NOT_PERMITTED'
    assert b.retrieve('event_id', eid, level=5).state == 'NOT_PERMITTED'
    ws, wg, wc, wh = fixture('weakening', tmp_path)
    wb = EvidenceBroker(wg, wc, select(wg, wc, wh), ws)
    ambiguous = next(n for n in wg.nodes if n.strength != 'EXACT')
    assert wb.retrieve('entity_id', ambiguous.node_id).state == 'IDENTITY_AMBIGUOUS'
    assert b.retrieve('edge_id', env.contextual_edges[0].edge_id).state == 'AVAILABLE_CONTEXT_ONLY'
    ref = graph.events[0].raw_reference.model_dump(mode='json')
    assert b.retrieve('provenance', {**ref, 'sha256': '0' * 64}).state == 'NOT_PERMITTED'
    with patch.object(store, 'read_raw', side_effect=FileNotFoundError):
        assert b.retrieve('event_id', eid).state == 'SOURCE_UNAVAILABLE'
    with patch('evidence_first_soc.investigation.broker.normalize', return_value=None):
        assert EvidenceBroker(graph, case, env, store, raw_permitted=True).retrieve('event_id', eid, level=5).state == 'AVAILABLE_RAW_ONLY'


@pytest.mark.parametrize('origin', ['DETERMINISTIC', 'ANALYST', 'MODEL'])
def test_all_origins_same_evidentiary_gate(origin, tmp_path):
    store, graph, case, hs = fixture('request_only', tmp_path)
    env, suggestions, claims, _ = investigate(graph, case, hs, store)
    broker = EvidenceBroker(graph, case, env, store)
    p = packet(graph, case, hs, store)
    claim = next(n for n in claims.nodes if n.node_type == 'CLAIM').model_copy(update={'origin': origin})
    assert validate_claim(claim, p, broker)['status'] == 'SUPPORTED'
    assert validate_claim(claim.model_copy(update={'predicate': 'RETRIEVAL_COMPLETED'}), p, broker)['status'] == 'UNSUPPORTED'
    assert validate_claim(claim.model_copy(update={'evidence_ids': ('invented',)}), p, broker)['status'] == 'UNRESOLVABLE'
    assert validate_claim(claim.model_copy(update={'provenance': (claim.provenance[0].model_copy(update={'sha256': '0' * 64}),)}), p, broker)['status'] == 'UNRESOLVABLE'
    mutated = claims.model_copy(update={'nodes': tuple(n.model_copy(update={'origin': origin}) for n in claims.nodes)})
    assert validate_graph(mutated, graph, p, broker)['evidentially_valid']
    missing = next(e for e in claims.edges if e.relation == 'MISSING')
    bad = claims.model_copy(update={'edges': tuple(e.model_copy(update={'relation': 'CONTRADICTED_BY'}) if e == missing else e for e in claims.edges)})
    assert not validate_graph(bad, graph, p, broker)['evidentially_valid']


def test_cli_levels(tmp_path, capsys):
    from evidence_first_soc.cli import main
    from evidence_first_soc.temporal_graph.artifacts import publish
    from evidence_first_soc.temporal_graph.cases import create
    from evidence_first_soc.temporal_graph.hypotheses import add_initial
    store, graph, case, hs = fixture('missing_link', tmp_path)
    publish(store, graph, add_initial(graph, create(graph)))
    args = ['--data-dir', str(store.root), 'case']
    assert main(args + ['investigate', case.case_id]) == 0
    assert 'CONTEXTUAL EVIDENCE' in capsys.readouterr().out
    eid = next(e.event_id for e in graph.events if e.event_id not in case.member_event_ids)
    assert main(args + ['context-explain', case.case_id, eid]) == 0
    assert json.loads(capsys.readouterr().out)['core_threshold'] == 4
    for level in range(6):
        assert main(args + ['disclose', case.case_id, '--level', str(level), '--event-id', eid, '--allow-raw']) == 0
        assert json.loads(capsys.readouterr().out)['level'] == level


def test_ranking_weakening_external_and_requested_context(tmp_path):
    from evidence_first_soc.temporal_graph.cases import make_case
    store, graph, _, _ = fixture('weakening', tmp_path)
    process = next(e.event_id for e in graph.events if e.event_type == 'process_creation')
    case = make_case(graph, [process], excluded=tuple(e.edge_id for e in graph.edges if len(e.supporting_event_ids) > 1))
    hs = derive(graph, case)
    env = select(graph, case, hs)
    entry = next(x for x in env.entries if 'CONTRADICTORY_OR_WEAKENING_EVIDENCE' in x.retrieval_reasons)
    assert entry.provenance and 'CASE_BOUNDARY_POLICY' in entry.nonmembership_reasons
    assert 'EXTERNAL_EDGE_TO_CASE' in entry.retrieval_reasons
    requested = select(graph, case, hs, requested=(entry.event_id,))
    assert 'ANALYST_REQUESTED_CONTEXT' in next(x for x in requested.entries if x.event_id == entry.event_id).retrieval_reasons
    reverse = graph.model_copy(update={'events': tuple(reversed(graph.events)), 'edges': tuple(reversed(graph.edges)), 'nodes': tuple(reversed(graph.nodes))})
    assert select(reverse, case, hs) == env
    bounded = select(graph, case, hs, budget=Budget(maximum_events=1))
    assert bounded.contextual_event_ids == (env.entries[0].event_id,)
    assert set(bounded.deferred_event_ids) | set(bounded.contextual_event_ids) == {x.event_id for x in env.entries}


def test_historical_investigation_replay_rejects_mutation(tmp_path):
    from evidence_first_soc.investigation.replay import bundle, replay
    store, graph, case, hs = fixture('clock_ambiguity', tmp_path)
    saved = bundle(*investigate(graph, case, hs, store))
    assert replay(json.loads(canonical(saved)), graph, case, hs, store) == saved
    saved['envelope']['entries'][0]['nonmembership_reasons'] = ['CASE_BOUNDARY_POLICY']
    with pytest.raises(ValueError, match='replay mismatch'):
        replay(saved, graph, case, hs, store)


def test_time_budget_and_identity_are_discovery_only(tmp_path):
    from evidence_first_soc.temporal_graph.cases import make_case
    store, graph, case, hs = fixture('clock_ambiguity', tmp_path)
    env = select(graph, case, hs, budget=Budget(neighborhood_seconds=0))
    assert len(env.entries) == 1  # equal nominal timestamps, still no cross-clock order
    assert all(not x.edge_ids for x in env.entries)
    with pytest.raises(ValueError, match='outside snapshot'):
        select(graph, case, hs, requested=('invented',))
    bad = case.model_copy(update={'member_event_ids': tuple(e.event_id for e in graph.events)})
    with pytest.raises(ValueError, match='membership mismatch'):
        select(graph, bad, hs)


def test_required_category_and_epistemic_validation(tmp_path):
    store, graph, case, hs = fixture('missing_link', tmp_path)
    env, suggestions, claims, _ = investigate(graph, case, hs, store)
    broker = EvidenceBroker(graph, case, env, store)
    p = packet(graph, case, hs, store)
    target = next(n for n in claims.nodes if n.node_type == 'EVIDENCE_REQUIREMENT' and n.predicate == 'NETWORK_OBSERVATION')
    bad = claims.model_copy(update={'nodes': tuple(n.model_copy(update={'predicate': 'FILE_OBSERVATION'}) if n == target else n for n in claims.nodes)})
    assert not validate_graph(bad, graph, p, broker)['evidentially_valid']
    observation = next(n for n in claims.nodes if n.node_type == 'OBSERVATION')
    bad = claims.model_copy(update={'nodes': tuple(n.model_copy(update={'predicate': 'VERIFIED_OUTCOME'}) if n == observation else n for n in claims.nodes)})
    assert not validate_graph(bad, graph, p, broker)['evidentially_valid']


def test_multiple_candidates_ranking_neighborhood_routing_and_dedup(tmp_path):
    from copy import deepcopy
    from evidence_first_soc.routing.engine import route
    from evidence_first_soc.routing.sigma import load_rules
    from evidence_first_soc.temporal_graph.cases import make_case
    rows = [json.loads(x) for x in Path('tests/fixtures/phase4/evaluation_capability_missing_link.jsonl').read_text().splitlines()]
    for n in range(3):
        row = deepcopy(rows[1])
        row['EventRecordID'] = str(100 + n)
        row['EventData']['UtcTime'] = '2026-01-02T00:00:0' + str(3 + n) + 'Z'
        rows.append(row)
    far = deepcopy(rows[1]); far['EventData']['UtcTime'] = '2026-01-02T02:00:00Z'; rows.append(far)
    path = tmp_path / 'population.jsonl'
    path.write_text(''.join(json.dumps(r) + '\n' for r in rows))
    store = Store(tmp_path / 'population')
    raw = ingest_file(path, 'sysmon', 'lab', store)
    events = [normalize(r, store.read_raw(r.raw_record_id)) for r in raw]
    routed = route(events, load_rules(), store)
    graph = build(events, routed.candidates, store=store)
    process = next(e.event_id for e in events if e.event_type == 'process_creation')
    case = make_case(graph, [process])
    env = select(graph, case, derive(graph, case), budget=Budget(maximum_events=2, maximum_per_category=2))
    assert len(env.entries) == 4
    assert len(env.contextual_event_ids) == 2 and len(env.deferred_event_ids) == 2
    assert len({x.event_id for x in env.entries}) == 4
    assert list(env.entries) == sorted(env.entries, key=lambda e: (-sum(e.ranking_components.values()), e.event_id))
    assert any('ROUTED_CONTEXT_ONLY' in x.retrieval_reasons for x in env.entries)
    assert all('ROUTING_STATE_NOT_INVESTIGATE' in x.nonmembership_reasons for x in env.entries if 'ROUTED_CONTEXT_ONLY' in x.retrieval_reasons)
    assert all(x.clock_scope.observed_timestamp.hour == 0 for x in env.entries)
    assert select(graph, case, derive(graph, case), budget=env.budget) == env


def test_no_redundant_hard_binding_suggestion(tmp_path):
    for name in ('clear_sequence', 'competing'):
        store, graph, case, hs = fixture(name, tmp_path)
        _, suggestions, _, _ = investigate(graph, case, hs, store)
        assert 'PROCESS_NETWORK_BINDING' not in {s.evidence_category for s in suggestions}
