"""Phase 11D synthetic contracts; no captured values or provider calls."""
import json
from pathlib import Path
import pytest
from evidence_first_soc.ingest import ingest_file
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.routing.sigma import load_rules,load_rule
from evidence_first_soc.routing.models import RoutingPolicy
from evidence_first_soc.source_aware.rules import contracts,applicability,evaluate_batch,State
from evidence_first_soc.source_aware.routing import route
from evidence_first_soc.source_aware.views import ConnectionViews,AssociationClaim
from evidence_first_soc.source_aware.consumers import build_cases,require_relation
from evidence_first_soc.zeek_native.layer import Scope,SourceIndex,read_records,identity,canonical

SCOPE=Scope(sensor='synthetic',capture='fixture')


def events(store,path,rows,source='sysmon',sensor='synthetic'):
    path.write_text(''.join(json.dumps(x)+'\n' for x in rows))
    return [normalize(r,store.read_raw(r.raw_record_id)) for r in ingest_file(path,source,sensor,store)]


def endpoint(code=3,**fields):
    return dict(EventID=code,Computer='fixture-machine',EventData=dict(UtcTime='2026-01-01T00:00:01Z',
        DestinationIp='192.0.2.2',DestinationPort=4444,**fields))


def network(**fields):
    return dict(ts=1,uid='C-fixture',**{'id.orig_h':'192.0.2.1','id.orig_p':1200,
        'id.resp_h':'2001:0db8::2','id.resp_p':53},**fields)


def sources(tmp_path,store,spec,scope=SCOPE,chunk=2):
    idx=SourceIndex(tmp_path/'index.sqlite'); old=[]; native=[]
    for family,rows in spec.items():
        path=tmp_path/(family+'.log')
        old+=events(store,path,rows,'zeek')
        os=list(read_records(path,scope)); native+=os
        for n in range(0,len(os),chunk): idx.add(os[n:n+chunk])
    idx.finish()
    return idx,old,native


@pytest.mark.parametrize('code,expected',[(22,State.EVENT_TYPE),(3,State.EVENT_TYPE)])
def test_process_rule_outside_event_scope(store,tmp_path,code,expected):
    e=events(store,tmp_path/'e.jsonl',[endpoint(code)])[0]
    r=next(r for r in load_rules() if r.reference.rule_id.endswith('301'))
    c=contracts([r])[r.reference.rule_id]
    a=applicability(c,e)
    assert a.applicability==expected and not a.missing_fields


def test_network_applicable_and_missing_are_distinct(store,tmp_path):
    es=events(store,tmp_path/'e.jsonl',[endpoint(Image=r'C:\powershell.exe'),endpoint()])
    rs=load_rules(); rule=next(r for r in rs if r.category=='network_connection')
    results=evaluate_batch(rs,es)
    a,b=[next(a for a in results[e.event_id] if a.rule_id==rule.reference.rule_id) for e in es]
    assert a.applicability==State.APPLICABLE and a.predicate_state=='MATCH'
    assert b.applicability==State.MISSING and b.missing_fields==('Image',) and not b.predicate_evaluated


def test_sensor_and_logsource_gates_precede_missing(store,tmp_path):
    rs=load_rules(); r=next(r for r in rs if r.category=='network_connection'); c=contracts(rs)[r.reference.rule_id]
    e=events(store,tmp_path/'e.jsonl',[endpoint()],sensor='excluded')[0]
    assert applicability(c.model_copy(update={'sensor_ids':('allowed',)}),e).applicability==State.SENSOR
    z=events(store,tmp_path/'z.jsonl',[network()],'zeek')[0]
    assert applicability(c,z).applicability==State.LOGSOURCE


def test_native_type_corrects_generic_network_fallback(store,tmp_path):
    idx,old,native=sources(tmp_path,store,{'ssl':[network(established=True)]})
    r=next(r for r in load_rules() if r.category=='network_connection'); c=contracts([r])[r.reference.rule_id]
    assert old[0].event_type=='network_connection'
    assert applicability(c,old[0],native[0]).applicability==State.EVENT_TYPE
    with pytest.raises(ValueError,match='binding'): applicability(c,old[0],native[0].model_copy(update={'raw':native[0].raw.model_copy(update={'sha256':'0'*64})}))
    idx.close()


@pytest.mark.parametrize('text,state',[
 ('id: 7aaac579-97ab-4f29-80d1-419d7c566e01\ntitle: Outside contract\nlogsource:\n  category: dns\ndetection:\n  s:\n    QueryName: example.test\n  condition: s\n',State.UNSUPPORTED),
 ('this: [is: malformed',State.MALFORMED)])
def test_unsupported_and_malformed_rules(store,tmp_path,text,state):
    p=tmp_path/'rule.yml';p.write_text(text);r=load_rule(p)
    e=events(store,tmp_path/'e.jsonl',[endpoint()])[0]
    assert applicability(contracts([r])[r.reference.rule_id],e).applicability==state


def test_predicate_not_called_for_inapplicable(store,tmp_path,monkeypatch):
    import evidence_first_soc.source_aware.rules as module
    z=events(store,tmp_path/'z.jsonl',[network(query='example.test')],'zeek')
    def forbidden(*a): raise AssertionError('predicate called outside scope')
    monkeypatch.setattr(module,'predicate_evaluate',forbidden)
    assert all(not a.predicate_evaluated for a in evaluate_batch(load_rules(),z)[z[0].event_id])


def test_applicable_malformed_field_not_missing(store,tmp_path):
    e=events(store,tmp_path/'e.jsonl',[endpoint(Image=12)])[0]
    results=evaluate_batch(load_rules(),[e])[e.event_id]
    a=next(r for r in results if r.rule_id.endswith('303'))
    assert a.applicability==State.APPLICABLE and a.predicate_state=='MALFORMED_INPUT' and not a.predicate_evaluated


def test_correlation_scope_and_threshold(store,tmp_path):
    es=events(store,tmp_path/'e.jsonl',[endpoint(1,Image=r'C:\powershell.exe',CommandLine='powershell -enc value')]*3)
    results=evaluate_batch(load_rules(),es)
    assert all(next(r for r in results[e.event_id] if r.rule_id.endswith('304')).predicate_state=='MATCH' for e in es)


def test_router_neutral_omission_and_historical_preservation(store,tmp_path):
    from evidence_first_soc.routing.indexed_engine import route as historical
    es=events(store,tmp_path/'z.jsonl',[network()],'zeek');rs=load_rules()
    before=historical(es,rs,store)
    after,typed=route(es,rs,store)
    assert before.candidates[0].routing_decision.value=='INSUFFICIENT_EVIDENCE'
    assert after.candidates[0].routing_decision.value=='IGNORE'
    assert not after.candidates[0].rule_evaluations
    assert after.policy==before.policy and after.policy_sha256==before.policy_sha256
    assert after.run_id!=before.run_id and after.candidates[0].candidate_id!=before.candidates[0].candidate_id
    assert historical(es,rs,store)==before


def test_router_capacity_unchanged(store,tmp_path):
    e=events(store,tmp_path/'e.jsonl',[endpoint()])[0]
    with pytest.raises(ValueError,match='max_events'): route([e]*10001,load_rules(),store,policy=RoutingPolicy(max_events=10000))


@pytest.mark.parametrize('spec',[
 {'dns':[network(query='example.test') for _ in range(19)]},
 {'dns':[network(query='example.test')],'ssl':[network(established=True)]},
 {'http':[network(resp_fuids=['F-fixture'])],'files':[network(fuid='F-fixture')]},
])
def test_views_and_case_membership_independent(store,tmp_path,spec):
    from evidence_first_soc.temporal_graph.builder import build
    from evidence_first_soc.correlation.policies import bind
    from evidence_first_soc.temporal_graph.cases import build_cases as old_cases
    idx,old,native=sources(tmp_path,store,spec,chunk=1);views=ConnectionViews(idx)
    ref=identity('zeek_connection',SCOPE.model_dump(),'C-fixture'); view=views.build(ref,page_size=2)
    assert view.source_record_count==len(native) and view.kind=='CONNECTION_VIEW'
    assert set(view.source_record_ids)=={o.source_record_id for o in native}
    graph=bind(build(old,store=store),'ANCHOR_GATED_SOFT_PROMOTION')
    before=old_cases(graph);after=build_cases(graph,source_relations=('REPORTED_ON_ZEEK_CONNECTION',))
    assert before==after and all(len(c.member_event_ids)==1 for c in after)
    if graph.edges:
        forged=graph.edges[0].model_copy(update={'relation_type':'REPORTED_ON_ZEEK_CONNECTION',
            'source_node':old[0].event_id,'target_node':old[-1].event_id,'hardness':'HARD_OBSERVED_OR_DETERMINISTIC'})
        with pytest.raises(ValueError,match='not permitted'): build_cases(graph.model_copy(update={'edges':(*graph.edges,forged)}))
    idx.close()


def test_case_relation_explicitly_excluded():
    with pytest.raises(ValueError): require_relation('case_builder','REPORTED_ON_ZEEK_CONNECTION')
    with pytest.raises(ValueError): require_relation('unknown_consumer','REPORTED_ON_ZEEK_CONNECTION')


def test_cross_batch_and_capture_scope(store,tmp_path):
    idx,old,native=sources(tmp_path,store,{'dns':[network(query='example.test')]*5},chunk=1)
    other=Scope(sensor=SCOPE.sensor,capture='other')
    rows=list(read_records(tmp_path/'dns.log',other));idx.add(rows);idx.finish()
    for scope in (SCOPE,other):
        ref=identity('zeek_connection',scope.model_dump(),'C-fixture')
        assert ConnectionViews(idx).build(ref).source_record_count==5
    assert set(o.source_record_id for o in rows).isdisjoint(o.source_record_id for o in native)
    idx.close()


def test_absent_uid_preserved_no_invented_view(store,tmp_path):
    value=network();del value['uid']
    idx,_,native=sources(tmp_path,store,{'dns':[value]})
    assert idx.get(native[0].source_record_id)==native[0]
    with pytest.raises(KeyError): ConnectionViews(idx).build(identity('zeek_connection',SCOPE.model_dump(),'invented'))
    idx.close()


def test_ipv6_partial_and_raw_disclosure(store,tmp_path):
    idx,_,native=sources(tmp_path,store,{'conn':[network(ip_proto=17)]})
    views=ConnectionViews(idx);ref=identity('zeek_connection',SCOPE.model_dump(),'C-fixture');rid=native[0].source_record_id
    view=views.build(ref);assert 'PARTIAL:conn' in view.uncertainty
    endpoints=view.sections['conn_summaries'][0]['endpoints']
    assert [(e['role'],e['address']) for e in endpoints]==[('originator','192.0.2.1'),('responder','2001:0db8::2')]
    for level in range(6):
        response=views.disclosure(ref,level,record_id=rid,raw_root=tmp_path)
        assert response['kind']=='CONNECTION_VIEW'
    assert views.disclosure(ref,4,record_id=rid)['observation']==native[0].model_dump(mode='json')
    assert views.disclosure(ref,5,record_id=rid,raw_root=tmp_path)['raw_utf8'].encode()==(tmp_path/'conn.log').read_bytes()
    with pytest.raises(ValueError): views.disclosure(ref,4,record_id='wrong')
    idx.close()


def test_next_evidence_exact_source_link_only(store,tmp_path):
    idx,_,native=sources(tmp_path,store,{'dns':[network(query='example.test')],'ntp':[network(mode=3)]})
    v=ConnectionViews(idx);ref=identity('zeek_connection',SCOPE.model_dump(),'C-fixture')
    assert v.next_evidence(ref,'DNS_TRANSACTION')['state']=='AVAILABLE_VIA_SOURCE_LINK'
    assert v.next_evidence(ref,'TLS_OBSERVATION')['state']=='SOURCE_NOT_COLLECTED'
    assert v.next_evidence(ref,'NTP_OBSERVATION')['state']=='SOURCE_COLLECTED_BUT_UNSUPPORTED'
    assert v.next_evidence(ref,'ENDPOINT_FILE_CREATION')['state']=='SOURCE_NOT_COLLECTED'
    assert v.next_evidence(ref,'DNS_TRANSACTION',already_present=[native[0].source_record_id])['state']=='UNRESOLVED'
    idx.close()


def test_unrelated_semantic_claims_rejected(store,tmp_path):
    idx,_,native=sources(tmp_path,store,{'dns':[network(query='different.test')],'ssl':[network(server_name='example.test')]})
    v=ConnectionViews(idx);ref=identity('zeek_connection',SCOPE.model_dump(),'C-fixture');claims=list(v.claims(ref))
    assert all(v.validate_claim(c) for c in claims)
    for predicate in ['DNS_QUERY_EQUALS_TLS_SERVER_NAME','FILE_TRANSFER_COMPLETED','AUTHORIZED','MALICIOUS']:
        assert not v.validate_claim(claims[0].model_copy(update={'predicate':predicate}))
    assert not v.validate_claim(claims[0].model_copy(update={'source_type':'wrong'}))
    assert not v.validate_claim(claims[0].model_copy(update={'connection_reference':'wrong'}))
    idx.close()


def test_view_partition_invariance(store,tmp_path):
    idx,_,native=sources(tmp_path,store,{'dns':[network(query='example.test')]*9,'ssl':[network()]})
    ref=identity('zeek_connection',SCOPE.model_dump(),'C-fixture');expected=ConnectionViews(idx).render(ref)
    other=SourceIndex(tmp_path/'other.sqlite')
    for o in reversed(native):other.add([o])
    other.finish()
    assert ConnectionViews(other).render(ref)==expected
    idx.close();other.close()


def test_context_ids_exact_bounded_inventory(store,tmp_path):
    idx,_,native=sources(tmp_path,store,{'dns':[network(query='example.test')]*8})
    view=ConnectionViews(idx);ref=identity('zeek_connection',SCOPE.model_dump(),'C-fixture')
    ids=[o.source_record_id for o in native]
    assert view.source_linked_ids(ref,within=ids[:3],exclude=ids[:1])==tuple(sorted(ids[1:3]))
    idx.close()


def test_scope_addition_does_not_change_cases(store,tmp_path):
    from evidence_first_soc.temporal_graph.builder import build
    from evidence_first_soc.correlation.policies import bind
    idx,old,native=sources(tmp_path,store,{'dns':[network(query='example.test')]*3},chunk=1)
    other=events(store,tmp_path/'other.jsonl',[network(query='example.test')]*3,'zeek',sensor='separate-capture-sensor')
    graph=bind(build(old+other,store=store),'ANCHOR_GATED_SOFT_PROMOTION')
    before=build_cases(graph)
    idx.add(read_records(tmp_path/'dns.log',Scope(sensor='synthetic',capture='second')));idx.finish()
    assert build_cases(graph,source_relations=('REPORTED_ON_ZEEK_CONNECTION',))==before
    assert len(before)==6
    idx.close()


def test_next_evidence_does_not_use_other_capture_inventory(store,tmp_path):
    idx,_,native=sources(tmp_path,store,{'dns':[network(query='example.test')]})
    path=tmp_path/'ssl.log';path.write_text(json.dumps(network())+'\n')
    idx.add(read_records(path,Scope(sensor='synthetic',capture='other')));idx.finish()
    ref=identity('zeek_connection',SCOPE.model_dump(),'C-fixture')
    assert ConnectionViews(idx).next_evidence(ref,'TLS_OBSERVATION')['state']=='SOURCE_NOT_COLLECTED'
    idx.close()


def test_correlation_malformed_peer_is_not_missing(store,tmp_path):
    good=endpoint(1,Image=r'C:\powershell.exe',CommandLine='powershell -enc value')
    bad=endpoint(1,Image=r'C:\powershell.exe',CommandLine=42)
    es=events(store,tmp_path/'e.jsonl',[good,bad])
    a=next(r for r in evaluate_batch(load_rules(),es)[es[0].event_id] if r.rule_id.endswith('304'))
    assert a.applicability==State.APPLICABLE and a.predicate_state=='MALFORMED_INPUT'
    assert a.malformed_fields==('correlation_member_evidence',)


def test_applicable_missing_and_malformed_routing_keeps_malformed(store,tmp_path):
    e=events(store,tmp_path/'e.jsonl',[endpoint(1,Image=42)])[0]
    run,results=route([e],load_rules(),store)
    a=next(a for a in results[e.event_id] if a.rule_id.endswith('301'))
    assert a.applicability==State.MISSING and a.malformed_fields==('Image',)
    evaluation=next(a for a in run.candidates[0].rule_evaluations if a.rule.rule_id.endswith('301'))
    assert evaluation.state.value=='MALFORMED_INPUT'
