"""Graph sharing must preserve identity, raw custody, ordering and policy boundaries."""
import json
from pathlib import Path
from unittest.mock import patch
import pytest
from test_investigation import fixture,NAMES
from evidence_first_soc.temporal_graph.context import GraphContext,GraphDraft
from evidence_first_soc.temporal_graph.packet import packet
from evidence_first_soc.model_eval.packet import packet as legacy,canonical
from evidence_first_soc.temporal_graph.interface import context
from evidence_first_soc.investigation.context import select
from evidence_first_soc.temporal_graph.builder import build

@pytest.mark.parametrize('name',NAMES)
def test_graph_context_packet_projection_provenance(name,tmp_path):
    store,g,c,hs=fixture(name,tmp_path);ctx=GraphContext(g,store)
    assert ctx.graph==g and canonical(ctx.graph)==canonical(g)
    assert ctx.project(c,hs)==context(g,c,hs)
    assert packet(ctx.graph,c,hs,store,graph_context=ctx)==legacy(g,c,hs,store)
    assert select(ctx.graph,c,hs,index=ctx.context_index())==select(g,c,hs)
    for n in g.nodes: assert ctx.nodes[n.node_id] is n
    for e in g.edges:
        assert ctx.edges[e.edge_id] is e
        assert e.edge_id in ctx.adjacency[e.source_node]
        assert e.edge_id in ctx.relations[e.relation_type]
        for i in e.supporting_event_ids:assert e.edge_id in ctx.evidence_edges[i]
    view=ctx.project(c,hs)
    assert all(e is ctx.edges[e.edge_id] for e in view.relationships)
    assert all(n is ctx.nodes[n.node_id] for n in view.nodes)
    assert ctx.canonical_bytes() is ctx.canonical_bytes()

def test_immutable_containers_and_changed_inputs_fail_closed(tmp_path):
    store,g,c,hs=fixture('clear_sequence',tmp_path);ctx=GraphContext(g,store)
    with pytest.raises(TypeError):ctx.nodes['new']=g.nodes[0]
    with pytest.raises(TypeError):ctx.graph.events[0].facts.clear()
    with pytest.raises(TypeError):ctx.graph.events[0].original_fields.clear()
    with pytest.raises(TypeError):ctx.graph.metrics['nodes']=0
    with pytest.raises(TypeError):ctx.binding['snapshot_id']='bad'
    with pytest.raises(Exception):ctx.graph.nodes[0].label='bad'
    with pytest.raises(Exception):ctx.graph.edges[0].provenance=()
    with pytest.raises(Exception):ctx.graph=g
    assert canonical(ctx.graph)==canonical(g)
    for key in ctx.binding:
        bad=dict(ctx.binding);bad[key]='changed'
        with pytest.raises(ValueError,match='binding'):ctx.assert_binding(bad)
    for key in ('snapshot_id','identity_policy_version','temporal_policy_version','graph_builder_version','grouping_policy_version','routing_policy_version'):
        bad=g.model_copy(update={'snapshot':g.snapshot.model_copy(update={key:'changed'})})
        with pytest.raises(ValueError):ctx.assert_graph(bad)
    bad=g.model_copy(update={'nodes':g.nodes[:-1]})
    with pytest.raises(ValueError):ctx.assert_graph(bad)
    with patch('evidence_first_soc.temporal_graph.context.code_hash',return_value='changed'):
        with pytest.raises(ValueError):ctx.project(c,hs)

def test_raw_change_after_reuse_and_external_mutation(tmp_path):
    store,g,c,hs=fixture('clear_sequence',tmp_path);ctx=GraphContext(g,store)
    packet(ctx.graph,c,hs,store,graph_context=ctx)
    e=g.events[0];path=store._path(e.raw_reference.raw_record_id,'.bin');data=path.read_bytes()
    path.chmod(0o644);path.write_bytes(data+b' ')
    with pytest.raises(ValueError):packet(ctx.graph,c,hs,store,graph_context=ctx)
    path.write_bytes(data)
    assert packet(ctx.graph,c,hs,store,graph_context=ctx)==legacy(g,c,hs,store)
    path.unlink()
    with pytest.raises((ValueError,FileNotFoundError)):packet(ctx.graph,c,hs,store,graph_context=ctx)
    g.events[0].original_fields['mutated']=True
    with pytest.raises(ValueError):ctx.assert_graph(g)
    assert 'mutated' not in ctx.graph.events[0].original_fields

def test_incremental_batch_and_historical_isolation(tmp_path):
    store,g,c,hs=fixture('clear_sequence',tmp_path)
    draft=GraphDraft(candidates=g.candidates,times=dict(g.times))
    for e in reversed(g.events):draft.add_event(e)
    for edge in g.edges:draft.add_relation(edge)
    ctx=draft.freeze_snapshot(store=store)
    assert ctx.graph==g and ctx.freeze_snapshot() is ctx
    subset=GraphContext.from_events(g.events[:1],store=store)
    with pytest.raises(ValueError):subset.assert_graph(g)
    with pytest.raises(ValueError):subset.project(c,hs)
    new=subset.add_event(g.events[1]).freeze_snapshot(store=store)
    assert new.graph==build(g.events[:2],store=store)
    assert len(subset.graph.events)==1
    bad=g.edges[0].model_copy(update={'strength':'WEAK'})
    with pytest.raises(ValueError):ctx.add_relation(bad).freeze_snapshot(store=store)

def test_no_rebuild_on_shared_packets(tmp_path):
    store,g,c,hs=fixture('clear_sequence',tmp_path);ctx=GraphContext(g,store)
    with patch('evidence_first_soc.temporal_graph.context.build',side_effect=AssertionError('redundant rebuild')):
        for _ in range(3):packet(ctx.graph,c,hs,store,graph_context=ctx)

def test_authoritative_schema_and_order(tmp_path):
    from evidence_first_soc.correlation.historical_v3 import models as old
    from evidence_first_soc.temporal_graph import models as new
    for name in ('Graph','Node','Edge','Snapshot','TimeEvidence'):
        assert getattr(old,name).model_json_schema()==getattr(new,name).model_json_schema()
    store,g,c,hs=fixture('clear_sequence',tmp_path)
    assert build(g.events[::-1],g.candidates[::-1],store=store,time_evidence=dict(g.times))==g

def test_fact_order_is_part_of_context_binding(tmp_path):
    store,g,c,hs=fixture('clear_sequence',tmp_path);ctx=GraphContext(g,store)
    events=tuple(e.model_copy(update={'facts':dict(reversed(list(e.facts.items())))}) for e in g.events)
    reordered=g.model_copy(update={'events':events})
    assert canonical(reordered)==canonical(g)
    with pytest.raises(ValueError,match='content mismatch'):ctx.assert_graph(reordered)
    new=GraphContext(reordered,store)
    assert packet(new.graph,c,hs,store,graph_context=new)==legacy(reordered,c,hs,store)

def test_archive_capture_shares_one_verified_snapshot(tmp_path):
    from evidence_first_soc.history.navigation import Archive
    from evidence_first_soc.temporal_graph.cases import build_cases
    store,g,c,hs=fixture('clear_sequence',tmp_path);ctx=GraphContext(g,store)
    with patch('evidence_first_soc.temporal_graph.context.build',side_effect=AssertionError('redundant rebuild')):
        body=Archive(store).capture(ctx.graph,build_cases(ctx.graph),event_index=len(g.events),timestamp='2026-09-08T00:00:00+00:00',graph_context=ctx)
    assert body['snapshot_id']==g.snapshot.snapshot_id

def test_context_index_cannot_answer_another_snapshot(tmp_path):
    store,g,c,hs=fixture('clear_sequence',tmp_path);ctx=GraphContext(g,store)
    other=GraphContext.from_events(g.events[:1],store=store)
    with pytest.raises(ValueError,match='snapshot mismatch'):
        select(ctx.graph,c,hs,index=other.context_index())
