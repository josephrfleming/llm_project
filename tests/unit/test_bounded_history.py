"""Independent synthetic execution contracts. Never use captured values."""
import json
from types import SimpleNamespace as NS
import pytest
from evidence_first_soc.bounded_history import Executor, Budget, PerformanceLimit
from evidence_first_soc.bounded_history.executor import HARD,SOFT
from evidence_first_soc.zeek_native.layer import normalize, Scope, identity, read_records, trace_raw, digest

SCOPE=Scope(sensor='synthetic',capture='test')

def obs(i=1,family='dns',scope=SCOPE,**kw):
    fields={'ts':i%50,'uid':'C-fixture','id.orig_h':'192.0.2.1','id.orig_p':1234,
        'id.resp_h':'2001:0db8::2','id.resp_p':53,'query':'example.test'}
    fields.update(kw)
    return normalize((json.dumps(fields)+'\n').encode(),scope=scope,family=family,
        source_file=family+'.log',file_sha256='a'*64,offset=i*500,line=i)

def executor(tmp_path,name='state',**kw):
    return Executor(tmp_path/(name+'.sqlite'),sources={f+'.log':'a'*64 for f in ('conn','dns','ssl','http','files')},**kw)

def run(tmp_path,rows,chunk=100,name='state'):
    e=executor(tmp_path,name)
    e.ingest(rows,chunk)
    h=e.execute(); e.seal()
    return e,h

@pytest.mark.parametrize('module',['engine','indexed_engine'])
def test_historical_guard_10001_unchanged(tmp_path,store,module):
    from importlib import import_module
    from evidence_first_soc.ingest import ingest_file
    from evidence_first_soc.ingest.adapters import normalize as legacy
    from evidence_first_soc.routing.models import RoutingPolicy
    from evidence_first_soc.routing.sigma import load_rules
    p=tmp_path/'conn.log'; p.write_text(json.dumps({'ts':1,'uid':'C-test','id.resp_h':'192.0.2.2','id.resp_p':443})+'\n')
    ref=next(iter(ingest_file(p,'zeek','synthetic',store)))
    ev=legacy(ref,store.read_raw(ref.raw_record_id))
    with pytest.raises(ValueError,match='within max_events'):
        import_module('evidence_first_soc.routing.'+module).route([ev]*10001,load_rules(),store,RoutingPolicy(max_events=10000))


def test_successor_over_10000_streamed(tmp_path):
    e,h=run(tmp_path,(obs(i) for i in range(1,10002)),chunk=1000)
    assert e.db.execute('SELECT count(*) FROM inventory').fetchone()[0]==10001
    assert e.db.execute('SELECT max(size) FROM case_final').fetchone()[0]==1
    assert e.db.execute("SELECT count(*) FROM edges WHERE class='SOURCE'").fetchone()[0]==10001
    e.close()


def test_four_chunks_and_reversed_interleaved_equivalence(tmp_path):
    rows=[obs(i,family=('dns','ssl','http')[i%3]) for i in range(1,311)]
    configs=[(rows,100),(rows,250),(list(reversed(rows)),500),(rows[::2]+rows[1::2],1000)]
    hashes=[]
    for n,(rs,c) in enumerate(configs):
        e,h=run(tmp_path,rs,c,str(n)); hashes.append(h)
        assert e.db.execute('SELECT count(*) FROM global_counts WHERE n>1').fetchone()[0]>0
        assert e.db.execute('SELECT count(*) FROM edges e JOIN physical a ON a.id=e.a JOIN physical b ON b.id=e.b WHERE a.chunk!=b.chunk').fetchone()[0]>0 if c==100 else True
        e.close()
    assert all(h==hashes[0] for h in hashes)


def test_source_link_not_case_membership_and_scopes(tmp_path):
    rows=[obs(1),obs(2,family='ssl'),obs(3,family='http'),obs(4,family='files',fuid='F-fixture'),
          obs(5,scope=Scope(sensor='other',capture='test')),obs(6,uid=None)]
    e,_=run(tmp_path,rows,1)
    assert e.db.execute('SELECT count(*) FROM refs WHERE kind="ZEEK_CONNECTION"').fetchone()[0]==2
    assert e.db.execute('SELECT count(*) FROM case_final').fetchone()[0]==6
    assert e.db.execute('SELECT max(size) FROM case_final').fetchone()[0]==1
    with pytest.raises(ValueError,match='allowlist'):
        e.edge(rows[0].source_record_id,rows[1].source_record_id,'REPORTED_ON_ZEEK_CONNECTION','INCIDENT_HARD')
    e.close()


def test_policy_equivalence_hard_anchor_promotes_direct_only(tmp_path):
    from evidence_first_soc.correlation.policies import evaluate
    from evidence_first_soc.temporal_graph.builder import HARD as HH, SOFT as SS
    rows=[obs(i) for i in range(1,6)]
    e=executor(tmp_path); e.ingest(rows,1); e.build_global(); e.route(); e.relations()
    ids=[o.source_record_id for o in rows]
    # Independent host/identity fixture, not inferred from the Zeek records.
    e.db.execute('UPDATE inventory SET host="synthetic-host"')
    e.db.executemany('DELETE FROM graph_postings WHERE event=?',[(i,) for i in ids[3:]])
    e.edge(ids[0],ids[1],'SAME_PROCESS','INCIDENT_HARD',4,ids[:2])
    e.edge(ids[1],ids[2],'SHARED_USER','SOFT',1,ids[1:3])
    e.edge(ids[2],ids[3],'SHARED_USER','SOFT',1,ids[2:4])
    e.cases()
    # Compare complete already-bound relation graph against the frozen policy evaluator.
    edges=[NS(edge_id=eid,source_node=a,target_node=b,relation_type=r,
        hardness=HH if c=='INCIDENT_HARD' else SS,weight=w,strength='WEAK')
        for eid,a,b,r,c,w in e.db.execute("SELECT id,a,b,relation,class,weight FROM edges WHERE class IN ('SOFT','INCIDENT_HARD')")]
    graph=NS(events=[NS(event_id=i) for i in ids],edges=edges,indexes={'host':{'synthetic-host':ids}},
        snapshot=NS(grouping_policy_version='correlation/7.1.0/ANCHOR_GATED_SOFT_PROMOTION'))
    import networkx as nx
    expected={frozenset(c) for c in nx.connected_components(evaluate(graph)[0])}
    actual={frozenset(r[0] for r in e.db.execute('SELECT event FROM membership WHERE root=?',(root,)))
        for root, in e.db.execute('SELECT DISTINCT root FROM membership')}
    assert expected==actual
    assert any(set(ids[:3])<=c for c in actual)
    assert len(actual)>1  # promoted event is never a new hard anchor
    assert e.verify_journal()>len(rows)
    assert e.db.execute('SELECT count(*) FROM case_final WHERE size>1').fetchone()[0]>0
    e.close()

@pytest.mark.parametrize('change',['source','policy'])
def test_checkpoint_mismatch_rejected(tmp_path,change):
    e=executor(tmp_path); e.ingest([obs()]); e.close()
    sources={f+'.log':'a'*64 for f in ('conn','dns','ssl','http','files')}
    if change=='source': sources['dns.log']='b'*64
    with pytest.raises(ValueError,match='checkpoint'):
        Executor(tmp_path/'state.sqlite',sources=sources,policy_hash='different' if change=='policy' else None)


def test_duplicate_replay_and_safe_restart(tmp_path):
    e=executor(tmp_path); rows=[obs(1),obs(2)]
    e.ingest(rows,1); before=e.execute(); e.close()
    e=executor(tmp_path); e.ingest(rows+rows,2); after=e.execute();e.seal()
    assert before==after
    assert e.db.execute('SELECT count(*) FROM records').fetchone()[0]==2
    assert e.verify_journal()==4
    e.close()


def test_low_resource_limit_fail_closed(tmp_path):
    with pytest.raises(PerformanceLimit,match='PERFORMANCE_LIMIT'):
        executor(tmp_path,budget=Budget(rss_mib=0.01))
    assert not (tmp_path/'state.sqlite').exists()


def test_wall_limit_midrun_no_final_seal(tmp_path):
    e=executor(tmp_path);e.ingest([obs()]);e.budget.start-=1201
    with pytest.raises(PerformanceLimit): e.execute()
    assert not e.db.execute("SELECT 1 FROM execution_checkpoint WHERE key='final'").fetchone()
    e.close()


def test_ipv6_partial_and_raw_binding(tmp_path):
    p=tmp_path/'dns.log'
    raw=b'{"ts":1.2500,"uid":"C-synthetic","query":"example.test","id.orig_h":"192.0.2.1","id.orig_p":10,"id.resp_h":"2001:0db8::2","id.resp_p":53,"unknown":true}\n'
    p.write_bytes(raw); rows=list(read_records(p,SCOPE))
    e=Executor(tmp_path/'raw.sqlite',sources={'dns.log':digest(raw)})
    e.ingest(rows);e.execute()
    restored=e.index.get(rows[0].source_record_id)
    assert restored.timestamp_numeric=='1.2500'
    assert restored.endpoints[1].address=='2001:0db8::2'
    assert restored.disposition=='PARTIAL'
    assert trace_raw(restored,tmp_path)==raw
    assert e.db.execute('SELECT state FROM routing').fetchone()[0]=='INSUFFICIENT_EVIDENCE'
    e.close()


def test_new_applicable_rules_fail_closed(tmp_path):
    e=executor(tmp_path);e.ingest([obs()]);e.build_global()
    key=next(iter(e.contracts));c=e.contracts[key]
    e.contracts[key]=c.model_copy(update={'sources':('zeek',),'event_types':('dns',)})
    with pytest.raises(ValueError,match='outside validated'):e.route()
    assert not e.db.execute("SELECT 1 FROM execution_checkpoint WHERE key='final'").fetchone()
    e.close()


def test_sparse_network_relations_match_historical_builder(tmp_path,store):
    from evidence_first_soc.ingest import ingest_file
    from evidence_first_soc.ingest.adapters import normalize as legacy
    from evidence_first_soc.temporal_graph.builder import build
    p=tmp_path/'conn.log'
    rows=[{'ts':t,'uid':'C-'+str(i),'id.orig_h':'192.0.2.1','id.orig_p':100+i,
           'id.resp_h':'2001:db8::2','id.resp_p':443} for i,t in enumerate((1,2,3,61,62,200))]
    p.write_text(''.join(json.dumps(x)+'\n' for x in rows))
    refs=list(ingest_file(p,'zeek','synthetic',store))
    events=[legacy(r,store.read_raw(r.raw_record_id)) for r in refs]
    native=list(read_records(p,SCOPE))
    mapping={ev.event_id:o.source_record_id for ev,o in zip(events,native)}
    old=build(events,store=store)
    expected={(tuple(sorted((mapping[x.source_node],mapping[x.target_node]))),x.relation_type)
        for x in old.edges if x.source_node in mapping and x.target_node in mapping}
    e=Executor(tmp_path/'equivalence.sqlite',sources={'conn.log':digest(p.read_bytes())})
    e.ingest(reversed(native),1);e.execute()
    actual={(tuple(sorted((a,b))),r) for a,b,r in e.db.execute("SELECT a,b,relation FROM edges WHERE class='SOFT'")}
    assert actual==expected
    assert len(actual)==6  # three adjacent pairs within their destination-minute postings
    e.close()


def test_source_aware_contract_results_equal_phase11d(tmp_path,store):
    from evidence_first_soc.ingest import ingest_file
    from evidence_first_soc.ingest.adapters import normalize as legacy
    from evidence_first_soc.source_aware.rules import evaluate_batch
    from evidence_first_soc.routing.sigma import load_rules
    all_native=[];old=[];sources={}
    for family in ('conn','dns','ssl','http','files'):
        p=tmp_path/(family+'.log')
        row={'ts':1,'uid':'C-synthetic','id.orig_h':'192.0.2.1','id.orig_p':10,
             'id.resp_h':'2001:db8::2','id.resp_p':53}
        if family=='dns':row['query']='example.test'
        if family=='files':row['fuid']='F-synthetic'
        p.write_text(json.dumps(row)+'\n')
        all_native.extend(read_records(p,SCOPE));sources[p.name]=digest(p.read_bytes())
        old.extend(legacy(r,store.read_raw(r.raw_record_id)) for r in ingest_file(p,'zeek','synthetic',store))
    results=evaluate_batch(load_rules(),old,native={v.event_id:o for v,o in zip(old,all_native)})
    e=Executor(tmp_path/'applicability.sqlite',sources=sources);e.ingest(all_native,1);e.execute()
    for v,o in zip(old,all_native):
        expected={a.rule_id:a.applicability.value for a in results[v.event_id]}
        assert dict(e.db.execute('SELECT rule,state FROM applicability WHERE event=?',(o.source_record_id,)))==expected
    e.close()


def test_midrun_memory_limit_and_checkpoint_preserved(tmp_path):
    e=executor(tmp_path);e.ingest([obs()]);e.budget.rss_mib=0.01
    with pytest.raises(PerformanceLimit):e.execute()
    assert e.db.execute("SELECT value FROM execution_checkpoint WHERE key='stage'").fetchone()[0]=='SOURCE_COMPLETE'
    assert not e.db.execute("SELECT 1 FROM execution_checkpoint WHERE key='final'").fetchone()
    e.close()


def test_scoped_clocks_do_not_create_temporal_relation(tmp_path):
    rows=[obs(1),obs(2,scope=Scope(sensor='other',capture='test'))]
    e,_=run(tmp_path,rows,1)
    assert e.db.execute("SELECT count(*) FROM edges WHERE class='SOFT'").fetchone()[0]==0
    e.close()


def test_journal_tampering_rejected(tmp_path):
    e,_=run(tmp_path,[obs(1),obs(2)])
    e.db.execute("UPDATE journal SET previous='changed' WHERE seq=2")
    with pytest.raises(ValueError,match='journal chain'):e.verify_journal()
    e.close()
