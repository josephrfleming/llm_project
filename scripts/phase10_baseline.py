"""Seal complete graph projections and pre-change downstream references locally."""
import gzip,json,hashlib,subprocess,cProfile,pstats,pickle,socket
from pathlib import Path
from unittest.mock import patch
from time import perf_counter
from evidence_first_soc.model_eval.packet import canonical
OUT=Path('experiments/phase10/graph_optimization_v1')
START='b38b29978be122380193b7ca02b0f21527ccb181'
def sha(b): return hashlib.sha256(b).hexdigest()
def write(name,x): (OUT/name).write_text(json.dumps(x,sort_keys=True,indent=2)+'\n')
def main():
    assert subprocess.check_output(['git','rev-parse','HEAD']).decode().strip()==START
    assert subprocess.check_output(['git','rev-parse','evidence-first-soc-phase9-v1^{}']).decode().strip()==START
    assert not (OUT/'golden_graph_manifest.json').exists()
    files=subprocess.check_output(['git','ls-files','experiments','tests/fixtures','data','src']).decode().splitlines()
    write('historical_freeze.json',dict(starting_head=START,tags=subprocess.check_output(['git','show-ref','--tags']).decode(),files={p:sha(Path(p).read_bytes()) for p in files}))
    graphs={}; refs=[]
    paths=sorted(Path('experiments/phase9/claim_validation_optimization_v1/golden').glob('*.json.gz'))+sorted(Path('experiments/phase8/routing_optimization_v1/golden').glob('*.graph.json.gz'))+sorted(Path('build').glob('**/history/*.graph'))
    for path in paths:
        raw=path.read_bytes(); obj=json.loads(gzip.decompress(raw) if path.suffix=='.gz' else raw)
        g=obj.get('graph',obj if 'snapshot' in obj and 'nodes' in obj else None)
        if g is None: continue
        encoded=canonical(g); h=sha(encoded)
        if h not in graphs:
            target=OUT/'golden'/(h+'.json.gz');target.write_bytes(gzip.compress(encoded,compresslevel=1,mtime=0))
            graphs[h]=dict(file=str(target.relative_to(OUT)),sha256=sha(target.read_bytes()),semantic_sha256=h,snapshot=g['snapshot'],events=len(g['events']),nodes=len(g['nodes']),edges=len(g['edges']),store=obj.get('store'),sources=[])
        graphs[h]['sources'].append(str(path))
        if obj.get('store'): graphs[h]['store']=obj['store']
        refs.append(dict(file=str(path),sha256=sha(raw),graph_sha256=h,sections={k:sha(canonical(v)) for k,v in obj.items() if k!='graph'} if 'graph' in obj else {}))
    # All Phase-8 graphs have a source store in their frozen manifest.
    p8=json.loads(Path('experiments/phase8/routing_optimization_v1/baseline_hashes.json').read_bytes())
    for r in p8['histories']:
        h=r['sections']['graph']['semantic_sha256']
        # canonical encoders agree for this corpus; fall back to canonical rehash.
        data=json.loads(gzip.decompress((Path('experiments/phase8/routing_optimization_v1')/r['sections']['graph']['file']).read_bytes()))
        graphs[sha(canonical(data))]['store']=r['store']
    for r in graphs.values():
        if not r['store']:
            p=next((Path(p) for p in r['sources'] if p.endswith('.graph')),None)
            if p:r['store']=str(p.parent.parent)
        assert r['store'],r['sources']
    write('golden_graph_manifest.json',dict(starting_head=START,projection='Entire Graph JSON, sorted object keys, original canonical array ordering; no fields excluded. Downstream objects preserved by immutable source bytes and section hashes.',graphs=list(graphs.values()),references=refs,graph_count=len(graphs),reference_count=len(refs),PROVIDER_CALLS=0))
    print('SEALED',len(graphs),len(refs),flush=True)
    from evidence_first_soc.temporal_graph.models import Graph
    from evidence_first_soc.temporal_graph.builder import build
    from evidence_first_soc.storage import Store
    from evidence_first_soc.correlation.packet import packet
    from evidence_first_soc.correlation.policies import bind
    from evidence_first_soc.temporal_graph.cases import build_cases
    from evidence_first_soc.temporal_graph.hypotheses import derive
    row=next(r for r in graphs.values() if r['events']==5000 and r['snapshot']['grouping_policy_version'].startswith('correlation/7.'))
    g=Graph.model_validate_json(gzip.decompress((OUT/row['file']).read_bytes())); store=Store(row['store'])
    case=max(build_cases(g),key=lambda c:len(c.member_event_ids));hs=derive(g,case)
    prof=cProfile.Profile()
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
        prof.enable(); rebuilt=build(g.events,g.candidates,store=store,time_evidence=dict(g.times)); prof.disable()
        t=perf_counter(); packet(g,case,hs,store); elapsed=perf_counter()-t
    stats=pstats.Stats(prof)
    rows=[dict(file=k[0],line=k[1],function=k[2],primitive_calls=v[0],calls=v[1],self_seconds=v[2],cumulative_seconds=v[3]) for k,v in stats.stats.items()]
    write('legacy_graph_profile.json',dict(events=len(g.events),nodes=len(g.nodes),edges=len(g.edges),functions=sorted(rows,key=lambda r:-r['cumulative_seconds']),packet_seconds=elapsed,serialized_bytes=len(canonical(g)),note='cProfile diagnostic graph timings; packet elapsed unprofiled. No NetworkX insertion in historical builder.'))
    print('PROFILE DONE',elapsed,flush=True)
if __name__=='__main__':main()
