"""Freeze exact Phase-7 semantic outputs before indexed implementation exists."""
import gzip, hashlib, json, pickle, socket, subprocess
from pathlib import Path
from unittest.mock import patch
from time import perf_counter
from validate_phase7 import metrics
from validate_phase6 import ROUTING_POLICY
from evidence_first_soc.routing.engine import route, canonical
from evidence_first_soc.routing.sigma import load_rules
from evidence_first_soc.storage import Store
from evidence_first_soc.temporal_graph.builder import build
from evidence_first_soc.temporal_graph.cases import build_cases
from evidence_first_soc.temporal_graph.hypotheses import derive
from evidence_first_soc.correlation.policies import bind
from evidence_first_soc.investigation.context import ContextIndex
from evidence_first_soc.investigation.models import Budget
OUT=Path('experiments/phase8/routing_optimization_v1')
POLICY='ANCHOR_GATED_SOFT_PROMOTION'
START='f9c1cac250c6fb24f649262041e46aeef99639dc'
def sha(data): return hashlib.sha256(data).hexdigest()
def write(name,data): (OUT/name).write_text(json.dumps(data,sort_keys=True,indent=2)+'\n')
def dump(x): return x.model_dump(mode='json')
def projection(run):
    result=dump(run)
    # Only implementation envelope varies. All IDs, derivation hashes and policy bindings remain exact.
    result.pop('implementation_version')
    return result

def sections(run,store):
    graph=bind(build(run.events,run.candidates,store=store),POLICY)
    cases=sorted(build_cases(graph),key=lambda c:c.case_id)
    index=ContextIndex(graph)
    hs={c.case_id:[dump(h) for h in derive(graph,c)] for c in cases}
    node_objects={n.node_id:n for n in graph.nodes}
    node_hashes={n.node_id:sha(canonical(dump(n))) for n in graph.nodes}
    def entry(e):
        assert all(n is node_objects[n.node_id] or n==node_objects[n.node_id] for n in e.identity_basis)
        value=e.model_dump(mode='json',exclude={'identity_basis'})
        value['identity_basis']=[node_hashes[n.node_id] for n in e.identity_basis]
        return dict(event_id=e.event_id,complete_entry_merkle_sha256=sha(canonical(value)))
    context={c.case_id:[entry(e) for e in index.retrieve(c,(),Budget())] for c in cases}
    return dict(routing=projection(run),graph=dump(graph),cases=[dump(c) for c in cases],hypotheses=hs,context=context),graph,cases

def main():
    assert subprocess.check_output(['git','rev-parse','HEAD']).decode().strip()==START
    assert not (OUT/'baseline_hashes.json').exists(), 'baseline is immutable'
    files={p:sha(Path(p).read_bytes()) for p in subprocess.check_output(['git','ls-files','experiments','tests/fixtures','src']).decode().splitlines()}
    write('historical_freeze.json',dict(starting_head=START,tags=subprocess.check_output(['git','show-ref','--tags']).decode(),files=files))
    rows=[]
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
      for path in sorted(Path('build/phase7').glob('*.pickle')):
        values=pickle.loads(path.read_bytes()); original=values[4] if len(values)==5 else values[0]
        store=Store(values[3]); t=perf_counter(); run=route(original.events,load_rules(),store,policy=ROUTING_POLICY)
        elapsed=perf_counter()-t
        assert sorted(run.candidates,key=lambda c:c.candidate_id)==list(original.candidates),path
        data,graph,cases=sections(run,store)
        blobs={}
        for name,value in data.items():
            encoded=canonical(value); target=f'golden/{path.stem}.{name}.json.gz'; (OUT/'golden').mkdir(exist_ok=True)
            if (OUT/target).exists() and (OUT/target).stat().st_size:
                assert gzip.decompress((OUT/target).read_bytes())==encoded
            else:
                (OUT/target).write_bytes(gzip.compress(encoded,compresslevel=1,mtime=0))
            blobs[name]=dict(file=target,semantic_sha256=sha(encoded),file_sha256=sha((OUT/target).read_bytes()))
        rows.append(dict(history=path.stem,events=len(run.events),legacy_routing_seconds=elapsed,sections=blobs,quality=metrics(graph,cases,values[2]),store=values[3]))
        print(path.stem,len(run.events),round(elapsed,3),flush=True)
    write('baseline_hashes.json',dict(starting_head=START,policy=POLICY,histories=rows,PROVIDER_CALLS=0))
if __name__=='__main__': main()
