"""Phase-8 contracts: frozen reference behavior and index boundary adversaries."""
import ast, gzip, hashlib, json, random
from pathlib import Path
from datetime import timedelta
import pytest
from test_routing import process,ingest
from evidence_first_soc.routing import engine as legacy
from evidence_first_soc.routing.models import RoutingPolicy
from evidence_first_soc.routing.sigma import load_rules

def modules():
    from evidence_first_soc.routing import indexed,indexed_engine
    return indexed,indexed_engine

def semantic(run):
    d=run.model_dump(mode='json'); d.pop('implementation_version'); return d

def test_legacy_engine_unchanged():
    assert hashlib.sha256(Path(legacy.__file__).read_bytes()).hexdigest()=='9079b285d01d0252301b2ca64777e5da5678c21c6b8c7739f8c11b87c24169a8'

@pytest.mark.parametrize('changes',[{}, {'ProcessGuid':None}, {'ParentProcessGuid':False}, {'Image':False}, {'CommandLine':None}, {'User':False}, {'UtcTime':None}])
def test_missing_malformed_and_route_equivalence(store,tmp_path,changes):
    indexed,engine=modules()
    events=ingest(store,tmp_path,[process(0,ProcessGuid='p'),process(1,**{'ParentProcessGuid':'p',**changes}),process(60),process(61)])
    p=RoutingPolicy(); a=legacy.route(events,load_rules(),store,p); b=engine.route(events,load_rules(),store,p)
    assert semantic(a)==semantic(b)
    assert b.implementation_version=='INDEXED_V1'
    assert engine.route(list(reversed(events)),load_rules(),store,p)==b

@pytest.mark.parametrize('window',[0,1,60,86400])
def test_dense_boundaries_dedup_and_order(store,tmp_path,window):
    indexed,engine=modules()
    events=ingest(store,tmp_path,[process(i,ProcessGuid='shared',ParentProcessGuid='shared') for i in [0,0,1,59,60,61,120]])
    p=RoutingPolicy(window_seconds=window)
    expected=legacy.native_temporal(events,p)
    assert indexed.native_temporal(events,p)==expected
    random.Random(81).shuffle(events)
    assert indexed.native_temporal(events,p)==expected
    assert len({s.signal_id for s in expected})==len(expected)


def test_index_owned_snapshot_rebuild_and_invalidation(store,tmp_path):
    indexed,engine=modules()
    events=ingest(store,tmp_path,[process(0),process(1,ParentProcessGuid='process-0')])
    a=indexed.TemporalIndex(events,60); b=indexed.TemporalIndex(list(reversed(events)),60)
    assert a.logical_entries()==b.logical_entries()
    assert a.provenance==b.provenance
    assert a.query_candidate_neighbors(events[0].event_id)
    old=dict(a.provenance)
    a.remove_event(events[1].event_id)
    with pytest.raises(ValueError): a.validate_provenance(old)
    a.add_event(events[1]);a.rebuild()
    assert a.provenance==b.provenance
    for field in ('source_snapshot','index_schema','build_code_sha256','window_seconds'):
        bad=dict(old);bad[field]='stale'
        with pytest.raises(ValueError): a.validate_provenance(bad)
    with pytest.raises(ValueError): a.add_event(events[0])
    events[0].facts.clear()
    assert a.logical_entries()==b.logical_entries()


def test_temporal_identity_safeguards(store,tmp_path):
    indexed,engine=modules()
    rows=[process(0,ProcessGuid='p'),process(1,ParentProcessGuid='p')]
    a=ingest(store,tmp_path,rows,sensor='first',name='a')
    b=ingest(store,tmp_path,rows,sensor='second',name='b')
    events=a+b
    events[1]=events[1].model_copy(update={'timestamp':None})
    p=RoutingPolicy()
    assert indexed.native_temporal(events,p)==legacy.native_temporal(events,p)
    assert not any(s.value=='parent_process' and set(s.source_event_ids)&{e.event_id for e in a} and set(s.source_event_ids)&{e.event_id for e in b} for s in indexed.native_temporal(events,p))


def test_nonempty_history_and_raw_replay_guard(store,tmp_path):
    indexed,engine=modules()
    events=ingest(store,tmp_path,[process(i) for i in range(8)])
    p=RoutingPolicy(minimum_history=2)
    assert semantic(legacy.route(events[-2:],load_rules(),store,p,events[:-2]))==semantic(engine.route(events[-2:],load_rules(),store,p,events[:-2]))
    events[-1].original_fields['unexpected']='tampered'
    with pytest.raises(ValueError,match='raw replay'): engine.route(events,load_rules(),store,p)


def test_development_and_heldout_evaluation_artifact():
    out=Path('experiments/phase8/routing_optimization_v1')
    if not (out/'equivalence_results.json').exists(): pytest.skip('evaluation not yet materialized')
    baseline=json.loads((out/'baseline_hashes.json').read_bytes())
    result=json.loads((out/'equivalence_results.json').read_bytes())
    assert result['SEMANTIC_MISMATCH_COUNT']==0
    assert len(result['histories'])==len(baseline['histories'])==22
    assert all(not r['semantic_mismatches'] and r['quality_identical'] for r in result['histories'])
    for row in baseline['histories']:
        for section in row['sections'].values():
            data=(out/section['file']).read_bytes()
            assert hashlib.sha256(data).hexdigest()==section['file_sha256']
            assert hashlib.sha256(gzip.decompress(data)).hexdigest()==section['semantic_sha256']


def test_all_temporal_families_randomized_and_microsecond_limits(store,tmp_path):
    from evidence_first_soc.ir import Fact,Entity
    indexed,engine=modules()
    events=ingest(store,tmp_path,[process(i) for i in range(45)])
    rng=random.Random(8001)
    for i,e in enumerate(events):
        typ=rng.choice(['authentication','process_creation','network_connection','alert','unknown'])
        fs=dict(e.facts)
        for name in ('process_guid','parent_process_guid','image','dst_ip'):
            value=rng.choice([None,False,'p','10.0.0.1','10.0.0.2']) if name=='dst_ip' else rng.choice([None,False,'p','q',''])
            fs[name]=Fact(value=value,source_path='/fixture')
        entities=[Entity(kind=k,key=k+str(rng.randrange(3))) for k in ('host','host','process','user')]
        timestamp=events[0].timestamp+timedelta(seconds=rng.choice([0,59,60,61]),microseconds=rng.choice([-1,0,1]))
        events[i]=e.model_copy(update=dict(event_type=typ,facts=fs,entities=entities,timestamp=timestamp,sensor=rng.choice(['a','b']),attacker_influenceability={k:f.influenceability for k,f in fs.items()}))
    for window in (0,1,60):
        p=RoutingPolicy(window_seconds=window)
        assert indexed.native_temporal(events,p)==legacy.native_temporal(events,p)


def test_cli_indexed_run_replay_and_compare(store,tmp_path,capsys):
    from evidence_first_soc.cli import main
    events=ingest(store,tmp_path,[process(0),process(1,ParentProcessGuid='process-0')])
    p=tmp_path/'normalized.json';p.write_text(json.dumps([e.model_dump(mode='json') for e in events]))
    prefix=['--data-dir',str(store.root),'routing']
    assert main(prefix+['compare',str(p),'--legacy','--optimized'])==0
    assert json.loads(capsys.readouterr().out)['SEMANTIC_MISMATCH_COUNT']==0
    legacy_out=tmp_path/'legacy-envelope.json'
    assert main(prefix+['run',str(p),'--implementation','LEGACY_PHASE7_ROUTER','--output',str(legacy_out)])==0
    capsys.readouterr()
    assert main(prefix+['replay',str(legacy_out)])==0
    capsys.readouterr()
    out=tmp_path/'indexed-run.json'
    assert main(prefix+['run',str(p),'--output',str(out)])==0
    capsys.readouterr()
    assert main(prefix+['replay',str(out)])==0
    capsys.readouterr()
    assert main(prefix+['indexes','stats',str(p)])==0
    capsys.readouterr()
    assert main(prefix+['explain-pair',str(p),events[0].event_id,events[1].event_id])==0
    report=json.loads(capsys.readouterr().out)
    assert 'parent_process' in report['discovery_families']
    assert report['rule_evaluations']
    record=json.loads(out.read_bytes());record['build_code_sha256']='stale';out=tmp_path/'stale.json';out.write_text(json.dumps(record))
    assert main(prefix+['replay',str(out)])==1
