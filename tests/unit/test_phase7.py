"""Core boundary adversarial tests; no model/provider dependency."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest
from evidence_first_soc.ingest import ingest_file
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.temporal_graph.builder import build, HARD
from evidence_first_soc.temporal_graph.cases import build_cases, explain, create, replay
from evidence_first_soc.temporal_graph.artifacts import publish, verify, load
from evidence_first_soc.correlation.policies import bind, evaluate, POLICIES, family
from evidence_first_soc.investigation.context import select
from evidence_first_soc.investigation.view import context_explain


def graph(store,tmp_path,rows):
    native=[]
    for i,(code,sec,machine,guid,user) in enumerate(rows):
        d=dict(UtcTime=(datetime(2026,1,1,tzinfo=timezone.utc)+timedelta(seconds=sec)).isoformat(),MachineGuid=machine,BootId='boot')
        if code==3: d['DestinationIp']='203.0.113.10'
        if guid: d['ProcessGuid']=guid
        if user: d['User']=user
        native.append(dict(EventID=code,EventRecordID=str(i),Computer=machine,EventData=d))
    p=tmp_path/'events.jsonl'; p.write_text(''.join(json.dumps(r)+'\n' for r in native))
    events=[normalize(r,store.read_raw(r.raw_record_id)) for r in ingest_file(p,'sysmon','lab',store)]
    return build(events,store=store),[e.event_id for e in events]


def test_weak_chain_cannot_propagate(store,tmp_path):
    g,ids=graph(store,tmp_path,[(1,0,'m','a','u'),(3,1,'m','a','u'),(1,40,'m','b','u'),(1,80,'m','c','u'),(1,120,'m','d','u')])
    assert len(build_cases(g))==1
    revised=bind(g,'ANCHOR_GATED_SOFT_PROMOTION'); cases=build_cases(revised)
    core=next(c for c in cases if ids[0] in c.member_event_ids)
    assert set(core.member_event_ids)==set(ids[:3])
    assert len(cases)==3
    reasons=explain(revised,core)['core_boundary_analysis']['rejected_bridges']
    assert any('NO_ESTABLISHED_HARD_ANCHOR' in r['failed_criteria'] for r in reasons)
    env=select(revised,core); entry=context_explain(core,env,ids[3])
    assert entry['membership']=='CONTEXTUAL_EVIDENCE' and entry['bridge_evidence'] and entry['provenance']


def test_hard_backbone_preserves_exact_relations(store,tmp_path):
    g,ids=graph(store,tmp_path,[(1,0,'m','a','u'),(3,1,'m','a','u'),(11,2,'m','a',None),(1,3,'m','b','u')])
    revised=bind(g,'HARD_BACKBONE'); cases=build_cases(revised)
    assert sorted(map(lambda c:len(c.member_event_ids),cases))==[1,3]
    assert {e.edge_id for e in g.edges if e.hardness==HARD}<={e.edge_id for e in revised.edges if e.hardness==HARD}


def test_independent_families_and_anchor_gate(store,tmp_path):
    g,ids=graph(store,tmp_path,[(1,0,'m','a',None),(3,1,'m','a',None),(1,4,'m','b',None)])
    assert len(build_cases(bind(g,'ANCHOR_GATED_SOFT_PROMOTION')))==2
    assert len(build_cases(bind(g,'MULTI_SIGNAL_PROMOTION')))==1
    revised=bind(g,'MULTI_SIGNAL_PROMOTION')
    # Repeated instances of TEMPORAL cannot substitute for HOST.
    es=[e for e in revised.edges if family(e)!='HOST']
    temporal=next(e for e in es if family(e)=='TEMPORAL' and ids[2] in e.supporting_event_ids)
    es.extend(temporal.model_copy(update={'edge_id':f'repeated-{i}'}) for i in range(8))
    changed=revised.model_copy(update={'edges':tuple(es)})
    assert len(build_cases(changed))==2


def test_weak_bridge_and_ambiguous_anchor_veto(store,tmp_path):
    g,ids=graph(store,tmp_path,[(1,0,'m','a','u'),(3,1,'m','a','u'),(1,2,'m','b','u'),(3,3,'m','b','u'),(1,4,'m','c','u')])
    for policy in POLICIES[1:]:
        revised=bind(g,policy); cases=build_cases(revised)
        assert len(cases)==3
        attempts=evaluate(revised)[2]
        assert any('ESTABLISHED_CORE_BRIDGE_VETO' in r['failed_criteria'] for r in attempts)
        if policy in ('ANCHOR_GATED_SOFT_PROMOTION','MULTI_SIGNAL_PROMOTION'):
            assert any('AMBIGUOUS_MULTIPLE_ANCHORS_BRIDGE_VETO' in r['failed_criteria'] for r in attempts)


def test_cross_host_username_destination_temporal_do_not_merge(store,tmp_path):
    g,ids=graph(store,tmp_path,[(1,0,'m1','a','u'),(3,1,'m1','a','u'),(1,2,'m2','b','u')])
    for policy in POLICIES[1:]: assert len(build_cases(bind(g,policy)))==2
    revised=bind(g,'MULTI_SIGNAL_PROMOTION')
    edge=next(e for e in g.edges if e.relation_type=='TEMPORALLY_NEAR')
    fabricated=edge.model_copy(update={'source_node':ids[0],'target_node':ids[2],'supporting_event_ids':(ids[0],ids[2]),'weight':50})
    revised=revised.model_copy(update={'edges':(*revised.edges,fabricated)})
    assert any('CROSS_HOST_REQUIRES_OBSERVED_BINDING' in r['failed_criteria'] for r in evaluate(revised)[2])
    assert len(build_cases(revised))==2


@pytest.mark.parametrize('policy',POLICIES[1:])
def test_policy_snapshot_and_journal_replay(store,tmp_path,policy):
    g,ids=graph(store,tmp_path,[(1,0,'m','a','u'),(3,1,'m','a','u'),(1,4,'m','b','u')]); revised=bind(g,policy)
    assert revised.snapshot!=g.snapshot
    journal=create(revised); publish(store,revised,journal)
    assert load(store)==(revised,journal)
    assert verify(store,revised,journal)['journal_replay']
    from evidence_first_soc.investigation import investigate
    from evidence_first_soc.temporal_graph.hypotheses import derive
    for case in build_cases(revised):
        assert investigate(revised,case,derive(revised,case),store)[3]['evidentially_valid']
    assert tuple(sorted(replay(journal)[0].values(),key=lambda c:c.case_id))==build_cases(revised)


def test_historical_snapshot_replay(store,tmp_path):
    from evidence_first_soc.correlation.historical_v3.builder import build as old_build
    from evidence_first_soc.temporal_graph.models import Graph
    g,ids=graph(store,tmp_path,[(1,0,'m','a','u'),(3,1,'m','a','u')])
    old=Graph.model_validate(old_build(g.events,store=store).model_dump()); journal=create(old)
    assert old.snapshot.grouping_policy_version=='grouping/3.0.0'
    publish(store,old,journal); assert verify(store,old,journal)['graph_replay']


def test_split_freeze_and_truth_isolation():
    root=Path(__file__).resolve().parents[2]; out=root/'experiments/phase7/deterministic_correlation_redesign_v1'
    manifest=json.loads((out/'heldout_generation_manifest.json').read_text())
    assert len(manifest['histories'])==10 and manifest['frozen_before_policy_implementation']
    forbidden=('episode_id','intended_episode_membership','benign_background','task_required','causal_relation','history_id')
    for meta in manifest['histories']:
        text=(out/meta['records']).read_text()
        assert all(key not in text for key in forbidden)
        assert meta['seed']!=6012026
    source=(root/'src/evidence_first_soc/correlation/policies.py').read_text()
    assert 'heldout_ground_truth' not in source and 'episode_id' not in source
