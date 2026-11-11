"""Phase-6 invariants; fixtures are inert and ground truth is validation-only."""
import importlib.util
from pathlib import Path
import json
import pytest
from evidence_first_soc.history.fixtures import generate, SCALES, TEMPLATES
from evidence_first_soc.history.metrics import quality, selection, contextual, ABLATIONS, next_judgment
from evidence_first_soc.history.navigation import Archive, page
from evidence_first_soc.temporal_graph.builder import build
from evidence_first_soc.temporal_graph.cases import build_cases
from evidence_first_soc.temporal_graph.hypotheses import derive
from evidence_first_soc.investigation import investigate
from evidence_first_soc.investigation.context import select
from evidence_first_soc.investigation.models import Budget

spec=importlib.util.spec_from_file_location('phase6',Path('scripts/validate_phase6.py'))
v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)

@pytest.mark.parametrize('scenario',TEMPLATES)
def test_generator_and_isolation(scenario,tmp_path):
    assert generate(scenario)==generate(scenario)
    store,events,ledger,meta,_=v.ingest_history(scenario,'SMALL',tmp_path)
    assert len(events)==75 and len(ledger)==75
    assert len({e.event_id for e in events})==75
    for e,r in zip(events,ledger):
        assert e.event_id==r['event_id'] and store.verify(e.raw_reference.raw_record_id)
        assert not set(r)&set(e.original_fields)
    assert {e.source for e in events}=={'sysmon','wazuh','zeek','suricata'}

@pytest.mark.parametrize('scale,count',SCALES.items())
def test_scales(scale,count):
    records,truth=generate('H',scale)
    assert len(records)==len(truth)==count
    assert all('episode_id' not in json.dumps(row) for _,row in records)

@pytest.mark.parametrize('scenario', ['B','C','D','E','F','G'])
def test_boundaries_and_splits(scenario,tmp_path):
    store,events,ledger,_,_=v.ingest_history(scenario,'SMALL',tmp_path)
    ids={r['event_id'] for r in ledger if not r['benign_background']}
    g=build([e for e in events if e.event_id in ids],store=store); cases=build_cases(g)
    q=quality(cases,[r for r in ledger if r['event_id'] in ids])
    assert q['over_merge_count']==(1 if scenario=='E' else 0)  # Frozen-policy finding, not silently repaired
    if scenario in 'BCD': assert len(cases)>=2
    if scenario in 'DFG': assert q['over_split_count']>=1


def test_context_budgets_and_ablations(tmp_path):
    store,events,ledger,_,_=v.ingest_history('H','SMALL',tmp_path)
    g=build(events,store=store); c=max(build_cases(g),key=lambda c:len(c.member_event_ids)); hs=derive(g,c)
    core=c.member_event_ids
    for n in (5,10,20,40):
        env=select(g,c,hs,budget=Budget(maximum_events=n))
        chosen,deferred=selection(env.entries,n)
        assert chosen==list(env.contextual_event_ids) and deferred==list(env.deferred_event_ids)
        assert c.member_event_ids==core
        for ablation in ABLATIONS:
            a,b=selection(env.entries,n,ablation)
            assert (a,b)==selection(tuple(reversed(env.entries)),n,ablation)
            assert not set(a)&set(b)
            assert set(a+b)=={e.event_id for e in env.entries}
    # Ablation really removes each targeted component, with an adversarial tie order.
    from types import SimpleNamespace
    for name,keys in ABLATIONS.items():
        if not keys: continue
        a=SimpleNamespace(event_id='a',ranking_components={keys[0]:0},retrieval_reasons=('x',))
        z=SimpleNamespace(event_id='z',ranking_components={keys[0]:10},retrieval_reasons=('x',))
        assert selection([a,z],1)[0]==['z']
        assert selection([a,z],1,name)[0]==['a']


def test_pagination_and_stale_cursors():
    items=[{'id':i} for i in range(51)]; cursor=None; result=[]
    while True:
        p=page(items,binding='snapshot-1',cursor=cursor,limit=7)
        result.extend(p['items']); cursor=p['next_cursor']
        if cursor is None: break
    assert result==items
    cursor=page(items,binding='snapshot-1',limit=7)['next_cursor']
    for changed,binding in [(items,'snapshot-2'),(items[:-1],'snapshot-1')]:
        with pytest.raises(ValueError):page(changed,binding=binding,cursor=cursor)
    for token in ('bad','../../etc/passwd'):
        with pytest.raises(ValueError):page(items,binding='snapshot-1',cursor=token)
    with pytest.raises(ValueError):page(items,binding='x',limit=0)


@pytest.fixture
def archive(tmp_path):
    store,events,ledger,_,_=v.ingest_history('A','SMALL',tmp_path)
    archive=Archive(store)
    for i in (1,4):
        g=build(events[:i],store=store)
        archive.capture(g,build_cases(g),event_index=i,timestamp=f'2026-09-08T00:00:0{i}+00:00')
    return archive,store,events,ledger


def test_history_diff_provenance_and_replay(archive):
    a,store,events,ledger=archive
    old=a.snapshots()[0]['cases'][0]; cid=old['case']['case_id']
    rows=a.history(cid)
    assert len(rows)==2
    assert a.show(cid,1)['case']==old['case']
    assert a.adjacent(cid,1,1)==a.show(cid,2)
    assert a.adjacent(cid,2,-1)==a.show(cid,1)
    assert a.show(cid,at='2026-09-08T00:00:02+00:00')['case']['case_revision']==1
    assert len(a.diff(cid,1,2)['events']['added'])==3
    assert len(a.event_history(events[0].event_id))==2
    claim=next(n for n in rows[-1]['claims']['nodes'] if n['node_type']=='CLAIM')
    assert a.trace(claim['node_id'])[0]['evidence'][0]['raw_verified']
    assert a.reverse(events[0].raw_reference.raw_record_id)[0]['events']==[events[0].event_id]
    for s in a.snapshots():
        g=a.graph(s['snapshot_id'])
        assert build(g.events,store=store)==g
    with pytest.raises(ValueError):a.show(cid,99)
    with pytest.raises(ValueError):a.graph('../bad')
    with pytest.raises(ValueError):a.capture(g,build_cases(g),event_index=4,timestamp='2026-09-08T00:00:04+00:00')


def test_cli_history(archive,capsys):
    from evidence_first_soc.cli import main
    a,store,events,_=archive; cid=a.snapshots()[0]['cases'][0]['case']['case_id']
    base=['--data-dir',str(store.root)]
    for args in [['case','history',cid,'--limit','1'],['case','show',cid,'--revision','1'],['case','show',cid,'--previous'],
        ['case','diff',cid,'--from','1','--to','2'],['case','context',cid,'--limit','1'],['case','events',cid,'--limit','1'],
        ['case','claims',cid,'--limit','1'],['case','raw-references',cid,'--limit','1'],['case','list','--limit','1'],
        ['case','investigate',cid,'--limit','1'],['event','history',events[0].event_id],['raw','verify',events[0].raw_reference.raw_record_id],
        ['raw','references',events[0].raw_reference.raw_record_id]]:
        assert main(base+args)==0
        assert json.loads(capsys.readouterr().out)


def test_next_evidence_and_stress(tmp_path):
    store,events,ledger,_,_=v.ingest_history('G','SMALL',tmp_path)
    g=build(events[:1],store=store); c=build_cases(g)[0]; hs=derive(g,c)
    env,suggestions,claims,_=investigate(g,c,hs,store)
    results=[next_judgment(s,c,ledger,{e.event_id:e for e in events},1) for s in suggestions]
    assert any(x['classification']=='USEFUL_AVAILABLE' and x['exists_later'] for x in results)
    assert all(x['passed'] for x in v.stress(store,g,c,hs,env,claims))
    # A real future event is raw-verifiable but cannot support a historical claim.
    from evidence_first_soc.investigation.broker import EvidenceBroker
    from evidence_first_soc.investigation.validation import validate_claim
    claim=next(n for n in claims.nodes if n.node_type=='CLAIM').model_copy(update={'evidence_ids':(events[1].event_id,), 'provenance':(events[1].raw_reference,)})
    assert validate_claim(claim,v.packet(g,c,hs,store),EvidenceBroker(g,c,env,store))['status']=='UNRESOLVABLE'


def test_archive_split_merge_retirement_and_timestamp(tmp_path):
    from evidence_first_soc.temporal_graph.cases import make_case
    store,events,_,_,_=v.ingest_history('A','SMALL',tmp_path)
    graph=build(events[:4],store=store); a=Archive(store)
    # Explicit supplied case partitions exercise lineage; grouping policy remains untouched.
    initial=build_cases(graph)
    a.capture(graph,initial,event_index=4,timestamp='2026-09-08T00:00:04+00:00')
    cid=initial[0].case_id
    excluded=tuple(e.edge_id for e in graph.edges if len(e.supporting_event_ids)>1)
    parts=[make_case(graph,[eid],excluded) for eid in initial[0].member_event_ids]
    a.capture(graph,parts,event_index=5,timestamp='2026-09-08T00:00:05+00:00')
    assert all(c['transition']=='SPLIT' for c in a.snapshots()[-1]['cases'])
    with pytest.raises(ValueError,match='retired'):a.show(cid)
    assert a.show(cid,at='2026-09-08T00:00:04+00:00')
    with pytest.raises(ValueError,match='retired'):a.show(cid,at='2026-09-08T00:00:05+00:00')
    with pytest.raises(ValueError,match='timezone'):a.show(cid,at='2026-09-08T00:00:05')
    # New merge ID must not accidentally reuse a retired ID at revision 1.
    merged=make_case(graph,initial[0].member_event_ids,case_id='case3_'+'a'*64)
    a.capture(graph,[merged],event_index=6,timestamp='2026-09-08T00:00:06+00:00')
    assert a.snapshots()[-1]['cases'][0]['transition']=='MERGE'


def test_capture_rejects_partial_or_overlapping_view(archive):
    a,store,events,_=archive
    g=build(events[:4],store=store); cases=build_cases(g)
    for supplied in ([],list(cases)*2):
        with pytest.raises(ValueError,match='partition'):
            a.capture(g,supplied,event_index=5,timestamp='2026-09-08T00:00:05+00:00')


def test_archive_content_mutation_rejected(archive):
    a,_,_,_=archive
    path=next(a.root.glob('history_*.json'))
    path.chmod(0o644)
    obj=json.loads(path.read_bytes()); obj['event_index']+=1
    path.write_text(json.dumps(obj))
    with pytest.raises(ValueError,match='content mismatch'):a.snapshots()


def test_complete_current_publication_is_readable(archive,capsys):
    from evidence_first_soc.history.navigation import publish_current
    from evidence_first_soc.temporal_graph.artifacts import load, verify
    from evidence_first_soc.temporal_graph.cases import create
    from evidence_first_soc.temporal_graph.hypotheses import add_initial
    from evidence_first_soc.cli import main
    a,store,events,_=archive
    g=build(events,store=store); j=add_initial(g,create(g))
    root=publish_current(store,g,j,store.root/'unused-routing.json')
    assert load(store)==(g,j)
    assert verify(store,g,j)['graph_replay']
    assert not list(root.glob('*.view.json'))
    assert main(['--data-dir',str(store.root),'case','list','--limit','1'])==0
    result=json.loads(capsys.readouterr().out)
    assert result['total']==len(build_cases(g))  # current full graph, not archived prefix
    c=build_cases(g)[0]
    assert main(['--data-dir',str(store.root),'case','events',c.case_id,'--limit','1'])==0
    assert json.loads(capsys.readouterr().out)['total']==len(c.member_event_ids)
