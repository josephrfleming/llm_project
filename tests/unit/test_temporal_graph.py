import json
from datetime import timedelta
from pathlib import Path
import pytest
from pydantic import ValidationError
from evidence_first_soc.ingest import ingest_file
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.temporal_graph.builder import build, HARD, SOFT, canonical
from evidence_first_soc.temporal_graph.models import TimeEvidence, Journal, Hypothesis, EvidenceLink
from evidence_first_soc.temporal_graph.time import compare
from evidence_first_soc.temporal_graph.cases import build_cases, create, replay, merge, split, recompute, explain
from evidence_first_soc.temporal_graph.hypotheses import derive, propose, revise, add_initial, assess
from evidence_first_soc.temporal_graph.artifacts import publish, load, verify, export_view
from evidence_first_soc.temporal_graph.interface import context, Proposal, ProposalBatch
from evidence_first_soc.routing.engine import route
from evidence_first_soc.routing.sigma import load_rules, DEFAULT_RULES
from evidence_first_soc.routing.artifacts import save_run

FIXTURE=Path(__file__).parents[1]/'fixtures'/'temporal'

def scenario(store,name,sensor='lab'):
    path=next(FIXTURE.glob(name+'_*.jsonl'))
    refs=ingest_file(path,'sysmon',sensor,store)
    return [normalize(r,store.read_raw(r.raw_record_id)) for r in refs]

def ingest(store,tmp_path,rows):
    path=tmp_path/'custom.jsonl'; path.write_text(''.join(json.dumps(r)+'\n' for r in rows))
    refs=ingest_file(path,'sysmon','lab',store)
    return [normalize(r,store.read_raw(r.raw_record_id)) for r in refs]

def test_stable_ids_raw_provenance_replay(store):
    events=scenario(store,'A'); g=build(events,store=store)
    assert g==build(list(reversed(events)),store=store)
    assert g==type(g).model_validate_json(canonical(g))
    for n in g.nodes:
        assert n.provenance and n.evidence and n.identity_basis and n.derivation
        assert all(store.verify(r.raw_record_id) for r in n.provenance)
    for e in g.edges:
        assert e.provenance and e.temporal_scope and e.supporting_event_ids and e.derivation_version
        assert {e.source_node,e.target_node}<={n.node_id for n in g.nodes}
    assert all(store.read_raw(e.raw_reference.raw_record_id) for e in events)
    assert g.snapshot.identity_policy_version and g.snapshot.temporal_policy_version

@pytest.mark.parametrize('name,count',[('A',1),('B',2),('C',3),('D',3),('F',2),('G',1),('H',1),('I',1),('J',1)])
def test_scenarios(store,name,count):
    g=build(scenario(store,name),store=store)
    assert len(build_cases(g))==count

def test_pid_scope_and_host_identity(store,tmp_path):
    events=scenario(store,'D'); g=build(events,store=store)
    ps=[n for n in g.nodes if n.node_type=='PROCESS']
    assert len(ps)==3 and all(n.strength=='UNRESOLVED' for n in ps)
    rows=[json.loads(x) for x in (FIXTURE/'D_pid_reuse.jsonl').read_text().splitlines()]
    for row in rows: row['EventData'].update(ProcessStartTime='2026-01-02T00:00:00Z')
    scoped=build(ingest(store,tmp_path,rows),store=store)
    assert len([n for n in scoped.nodes if n.node_type=='PROCESS'])==1
    assert all(n.strength=='EXACT' for n in scoped.nodes if n.node_type=='HOST')

def test_nonexact_identity_has_derivation_assumptions(store,tmp_path):
    rows=[json.loads(x) for x in (FIXTURE/'H_competing.jsonl').read_text().splitlines()]
    for row in rows: del row['EventData']['MachineGuid']
    g=build(ingest(store,tmp_path,rows),store=store)
    merged=[n for n in g.nodes if n.strength!='EXACT' and len(n.evidence)>1]
    assert merged and all(n.assumptions and n.derivation and n.provenance for n in merged)
    assert not any(e.hardness==HARD and len(e.supporting_event_ids)>1 for e in g.edges)

def test_username_not_principal(store):
    g=build(scenario(store,'C'),store=store)
    users=[n for n in g.nodes if n.node_type=='USER']
    assert len(users)==3 and all(n.identity_basis=='USERNAME_OBSERVATION_ONLY' for n in users)

def test_time_uncertainty(store):
    events=scenario(store,'E'); g=build(events,store=store); a,b=[t for _,t in g.times]
    assert compare(a,b)=='ORDER_UNRESOLVED'
    b=b.model_copy(update={'source_clock':a.source_clock})
    assert compare(a,b)=='POSSIBLY_OVERLAPPING'
    later=b.model_copy(update={'observed_timestamp':a.observed_timestamp+timedelta(seconds=10)})
    assert compare(a,later)=='DEFINITELY_BEFORE'
    assert compare(later,a)=='DEFINITELY_AFTER'
    skew=later.model_copy(update={'source_clock':'another-sensor'})
    assert compare(a,skew)=='ORDER_UNRESOLVED'
    calibrated_a=a.model_copy(update={'known_clock_offset':0})
    calibrated_b=skew.model_copy(update={'known_clock_offset':10})
    assert compare(calibrated_a,calibrated_b)=='POSSIBLY_OVERLAPPING'
    assert compare(a,b.model_copy(update={'observed_timestamp':None}))=='ORDER_UNRESOLVED'
    altered=a.model_copy(update={'observed_timestamp':a.observed_timestamp+timedelta(seconds=1)})
    with pytest.raises(ValueError): build(events,store=store,time_evidence={g.times[0][0]:altered})


def test_hard_soft_and_bridge(store):
    g=build(scenario(store,'G'),store=store); case=build_cases(g)[0]
    edge=next(e for e in g.edges if e.relation_type=='PROCESS_PARENT_OF')
    assert edge.hardness==HARD
    assert all(e.hardness==SOFT and e.epistemic_status=='HEURISTIC' for e in g.edges if e.relation_type in ('TEMPORALLY_NEAR','SAME_HOST'))
    why=explain(g,case)
    assert edge.edge_id in why['counterfactual_bridges'][0]['single_edge_removals_that_split']
    assert len(build_cases(g,excluded=(edge.edge_id,)))==2
    assert len(why['what_caused_each_event_to_join'])==2
    assert why['what_caused_each_event_to_join'][1]['edge_ids']


def test_reversible_create_merge_split_recompute(store):
    g=build(scenario(store,'B'),store=store); j=create(g); original=canonical(j)
    active,_=replay(j); j2=merge(g,j,active.keys(),'analyst review groups two hosts provisionally')
    merged=list(replay(j2)[0].values())[0]
    assert explain(g,merged)['disconnected_components']==2
    j3=split(g,j2,merged.case_id,[[e] for e in merged.member_event_ids],'separate independent host observations')
    assert len(replay(j3)[0])==2 and canonical(j)==original
    first=next(iter(replay(j3)[0])); j4=recompute(g,j3,first)
    assert replay(j4)[0][first].case_revision==2
    assert replay(Journal.model_validate_json(canonical(j4)))==replay(j4)
    tampered=j4.model_copy(update={'events':j4.events[:-1]+(j4.events[-1].model_copy(update={'reason':'tamper'}),)})
    with pytest.raises(ValueError): replay(tampered)
    with pytest.raises(ValueError): split(g,j2,merged.case_id,[merged.member_event_ids,merged.member_event_ids],'bad split')


def test_recompute_bridge_and_membership_events(store):
    g=build(scenario(store,'G'),store=store); j=create(g); old=next(iter(replay(j)[0]))
    edge=next(e for e in g.edges if e.relation_type=='PROCESS_PARENT_OF')
    j2=recompute(g,j,old,(edge.edge_id,)); assert len(replay(j2)[0])==2
    j3=recompute(g,j,old,members=[g.events[0].event_id])
    assert j3.events[-1].event_type=='EVENT_REMOVED'
    j4=recompute(g,j3,old,members=[e.event_id for e in g.events])
    assert j4.events[-1].event_type=='EVENT_ADDED'


def test_hypothesis_support_missing_competition(store):
    g=build(scenario(store,'A'),store=store); c=build_cases(g)[0]; hs=derive(g,c)
    assert all(h.epistemic_status=='HYPOTHESIS' and h.confidence_status=='UNASSESSED' for h in hs)
    retrieval=next(h for h in hs if h.hypothesis_type=='POSSIBLE_RETRIEVAL_ACTIVITY')
    assert set(retrieval.missing_expected_evidence)=={'FILE_OBSERVATION','VERIFIED_OUTCOME'}
    assert not retrieval.contradicted_by
    assert {'LEGITIMATE_ADMINISTRATION','AUTOMATED_MAINTENANCE','SUSPICIOUS_REMOTE_ACTIVITY'}<={h.hypothesis_type for h in hs}
    assert len(context(g,c,hs).active_hypotheses)==len(hs)
    assert 'VERIFIED_OUTCOME' in assess('RETRIEVAL_COMPLETED',retrieval.supported_by)


def test_request_is_not_completion(store):
    g=build(scenario(store,'I'),store=store); hs=derive(g,build_cases(g)[0])
    retrieval=next(h for h in hs if h.hypothesis_type=='POSSIBLE_RETRIEVAL_ACTIVITY')
    assert {'NETWORK_OBSERVATION','FILE_OBSERVATION','VERIFIED_OUTCOME'}<=set(retrieval.missing_expected_evidence)
    assert 'RETRIEVAL_COMPLETED' not in {h.hypothesis_type for h in hs}
    assert not any(n.node_type=='HYPOTHESIS' for n in g.nodes)


def test_contradiction_revision_and_rejection(store):
    g=build(scenario(store,'J'),store=store); j=add_initial(g,create(g)); active,hs=replay(j)
    h=next(h for h in hs.values() if h.hypothesis_type=='POSSIBLE_REMOTE_AUTHENTICATION_SEQUENCE')
    assert h.status=='WEAKENED' and h.contradicted_by
    assert not {s.evidence_id for s in h.supported_by}&{s.evidence_id for s in h.contradicted_by}
    revised=revise(g,j,h.hypothesis_id,status='REJECTED',reason='analyst rejects sequence')
    assert replay(revised)[1][h.hypothesis_id].revision==2 and h.revision==1
    assert revised.events[-1].event_type=='HYPOTHESIS_REJECTED'
    with pytest.raises(ValueError): revise(g,j,h.hypothesis_id,status='SUPPORTED',reason='unsupported upgrade')


def test_observation_boundary_and_typed_proposals(store):
    g=build(scenario(store,'I'),store=store); c=build_cases(g)[0]
    with pytest.raises(ValueError): propose(g,c,'RETRIEVAL_COMPLETED','complete',origin='MODEL')
    with pytest.raises(ValueError): propose(g,c,'RETRIEVAL_COMPLETED','complete',support=(EvidenceLink(evidence_id=g.events[0].event_id,category='VERIFIED_OUTCOME',explanation='invented'),))
    with pytest.raises(ValidationError): Proposal(proposal_type='OBSERVED_EVENT',statement='bad',evidence_ids=(),assumptions=())
    with pytest.raises(ValidationError): ProposalBatch(proposals=(),observed_evidence_overrides={})


def test_phase2_provenance_serialization_persisted_replay(store):
    events=scenario(store,'A'); run=route(events,load_rules(),store); manifest=save_run(run,DEFAULT_RULES,store)
    g=build(events,run.candidates,store=store); j=add_initial(g,create(g)); publish(store,g,j,manifest)
    assert load(store)==(g,j)
    assert verify(store,g,j)['graph_replay']
    assert g.snapshot.rule_snapshot==(run.candidates[0].ruleset_snapshot,)
    assert len(g.indexes['candidate_id'])==len(run.candidates)
    assert len([e for e in g.edges if e.relation_type=='CANDIDATE_SUPPORTED_BY'])==sum(len(c.source_event_ids) for c in run.candidates)
    view=export_view(g,j)
    assert {'CASE','HYPOTHESIS','EVENT'}<={n['node_type'] for n in view['nodes']}
    assert all(n['epistemic_status']=='HYPOTHESIS' for n in view['nodes'] if n['node_type']=='HYPOTHESIS')


def test_indexed_construction_sparse_population(store,tmp_path):
    row=json.loads((FIXTURE/'I_request_only.jsonl').read_text())
    rows=[]
    for i in range(100):
        r=json.loads(json.dumps(row)); r['Computer']=f'h-{i}'; r['EventData']['MachineGuid']=f'm-{i}'; rows.append(r)
    g=build(ingest(store,tmp_path,rows),store=store)
    assert g.metrics.get('relationship_lookups',0)==0
    assert len(build_cases(g))==100
    assert set(('host','process','user','destination_ip','domain','file_path','time_bucket','candidate_id'))<=g.indexes.keys()
    assert g.metrics['index_hit_count']>=100


def test_raw_tampering_rejected(store):
    e=scenario(store,'I')[0]
    altered=e.model_copy(update={'event_type':'network_connection'})
    with pytest.raises(ValueError): build([altered],store=store)


def test_node_and_edge_epistemic_validation(store):
    from evidence_first_soc.temporal_graph.models import Node, Edge
    g=build(scenario(store,'G'),store=store)
    node=next(n for n in g.nodes if n.node_type=='EVENT')
    with pytest.raises(ValidationError): Node.model_validate({**node.model_dump(),'epistemic_status':'HYPOTHESIS'})
    edge=next(e for e in g.edges if e.hardness==HARD)
    with pytest.raises(ValidationError): Edge.model_validate({**edge.model_dump(),'epistemic_status':'HEURISTIC'})
    with pytest.raises(ValidationError): TimeEvidence.model_validate({**g.times[0][1].model_dump(),'known_clock_offset':float('nan')})


def test_ip_scope_path_identity_file_creation(store,tmp_path):
    template=json.loads((FIXTURE/'I_request_only.jsonl').read_text()); rows=[]
    for code,t in [(11,'00:00:01'),(23,'00:00:02'),(3,'00:00:03'),(3,'00:03:03')]:
        r=json.loads(json.dumps(template)); r['EventID']=code
        r['EventData'].update(UtcTime='2026-01-02T'+t+'Z',TargetFilename='C:\\temp\\artifact',DestinationIp='203.0.113.10')
        rows.append(r)
    g=build(ingest(store,tmp_path,rows),store=store)
    files=[n for n in g.nodes if n.node_type=='FILE']
    assert len(files)==1 and files[0].identity_basis=='PATH_IDENTITY'
    assert len([n for n in g.nodes if n.node_type=='IP_ADDRESS'])==2
    assert len([e for e in g.edges if e.relation_type=='PROCESS_CREATED_FILE'])==1


def test_stale_hypothesis_excluded_from_future_context(store):
    g=build(scenario(store,'I'),store=store); j=add_initial(g,create(g)); active,hs=replay(j); cid=next(iter(active))
    j2=recompute(g,j,cid); c=replay(j2)[0][cid]
    assert not context(g,c,tuple(hs.values())).active_hypotheses
    with pytest.raises(ValueError): revise(g,j2,next(iter(hs)),reason='stale')
    j3=add_initial(g,j2)
    assert context(g,c,tuple(replay(j3)[1].values())).active_hypotheses


def test_dense_index_emits_sparse_adjacency(store,tmp_path):
    row=json.loads((FIXTURE/'I_request_only.jsonl').read_text()); rows=[]
    for i in range(80):
        r=json.loads(json.dumps(row)); r['EventData']['SequenceNumber']=i; rows.append(r)
    g=build(ingest(store,tmp_path,rows),store=store)
    assert g.metrics['relationship_lookups']==79
    assert len(build_cases(g))==1
    assert len([e for e in g.edges if e.relation_type=='SAME_PROCESS'])==79


def test_recompute_against_changed_snapshot_preserves_history(store):
    events=scenario(store,'G'); original=build(events,store=store); j=create(original)
    cid=next(iter(replay(j)[0])); old=canonical(j)
    changed=build(events[:1],store=store)
    updated=recompute(changed,j,cid,excluded=(),members=[events[0].event_id])
    current=replay(updated)[0][cid]
    assert current.created_from_snapshot==changed.snapshot
    assert updated.events[0].cases[0].created_from_snapshot==original.snapshot
    assert current.case_revision==2 and canonical(j)==old


def test_merge_split_cli_and_verified_replay(store,capsys):
    from evidence_first_soc.cli import main
    g=build(scenario(store,'B'),store=store); publish(store,g,create(g))
    prefix=['--data-dir',str(store.root)]; ids=list(replay(load(store)[1])[0])
    assert main(prefix+['case','merge',*ids,'--reason','analyst provisional review'])==0
    capsys.readouterr(); g,j=load(store); merged=next(iter(replay(j)[0].values()))
    assert explain(g,merged)['explicit_grouping_override']=='analyst provisional review'
    assert verify(store,g,j)['journal_replay']
    assert main(prefix+['case','split',merged.case_id,'--partitions',json.dumps([[e] for e in merged.member_event_ids]),'--reason','independent observations'])==0
    capsys.readouterr(); g,j=load(store)
    assert len(replay(j)[0])==2 and verify(store,g,j)['journal_replay']
