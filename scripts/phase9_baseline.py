"""Freeze legacy inputs and complete outputs before any validator optimization."""
import gzip, hashlib, json, pickle, socket, subprocess, sys
from pathlib import Path
from time import perf_counter, process_time
from unittest.mock import patch
from collections import Counter
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'src'))
from evidence_first_soc.model_eval.packet import canonical
from evidence_first_soc.investigation import validation as legacy
from evidence_first_soc.investigation.broker import EvidenceBroker
from evidence_first_soc.investigation.context import select
from evidence_first_soc.investigation.reasoning import materialize, next_evidence
from evidence_first_soc.temporal_graph.hypotheses import derive
from evidence_first_soc.temporal_graph.cases import build_cases
from evidence_first_soc.correlation.policies import bind
from evidence_first_soc.storage import Store
OUT=Path('experiments/phase9/claim_validation_optimization_v1')
START='8d0e701233b0d26207fae6d1ca95f667e360e9b8'
def sha(b): return hashlib.sha256(b).hexdigest()
def write(name,obj): (OUT/name).write_bytes(json.dumps(obj,sort_keys=True,indent=2).encode()+b'\n')
def dump(x): return x.model_dump(mode='json')
def save(name,obj):
    data=canonical(obj); path=OUT/'golden'/f'{name}.json.gz'
    Store.immutable_write(path,gzip.compress(data,compresslevel=1,mtime=0))
    return dict(file=str(path.relative_to(OUT)),sha256=sha(path.read_bytes()),semantic_sha256=sha(data))
def prepare(g,c,hs,store):
    from evidence_first_soc.correlation.packet import packet
    env=select(g,c,hs); b=EvidenceBroker(g,c,env,store)
    suggestions=next_evidence(g,c,hs,env,b)
    return packet(g,c,hs,store),env,materialize(g,c,hs,env,suggestions)
def evaluate(name,g,c,hs,store,prepared=None):
    checkpoint=OUT/'golden'/f'{name}.measurement.json'
    if checkpoint.exists(): return json.loads(checkpoint.read_bytes())
    p,env,cg=prepared or prepare(g,c,hs,store)
    b=EvidenceBroker(g,c,env,store); results=[]; counts=Counter(); times=Counter()
    original=legacy.validate_claim; retrieve=b.retrieve
    def claim(n,*args):
        counts['claim_lookup']+=1; t=perf_counter(); v=original(n,*args); times['claim_validation']+=perf_counter()-t
        results.append(dict(claim=dump(n),result=v)); return v
    def retrieval(kind,*args,**kw):
        counts[kind+'_lookup']+=1; t=perf_counter(); v=retrieve(kind,*args,**kw); times[kind+'_lookup']+=perf_counter()-t; return v
    t=perf_counter(); cpu=process_time()
    with patch.object(legacy,'validate_claim',claim),patch.object(b,'retrieve',retrieval): result=legacy.validate_graph(cg,g,p,b)
    elapsed=perf_counter()-t; cpu=process_time()-cpu
    row=dict(name=name,events=len(g.events),claims=len(results),nodes=len(cg.nodes),edges=len(cg.edges),seconds=elapsed,cpu_seconds=cpu,invocations=dict(counts),stage_seconds=dict(times))
    item=dict(graph=dump(g),case=dump(c),packet=dump(p),envelope=dump(env),claim_graph=dump(cg),store=str(store.root),claim_results=results,graph_result=result)
    row.update(save(name,item)); (OUT/'golden'/f'{name}.measurement.json').write_bytes(canonical(row)); print(name, row['events'],row['claims'],round(elapsed,3),flush=True); return row

def main():
    OUT.mkdir(parents=True,exist_ok=True); (OUT/'golden').mkdir(exist_ok=True)
    assert subprocess.check_output(['git','rev-parse','HEAD']).decode().strip()==START
    assert not (OUT/'golden_validation_manifest.json').exists(),'baseline is immutable'
    assert subprocess.check_output(['git','rev-parse','evidence-first-soc-phase8-v1^{}']).decode().strip()==START
    frozen={p:sha(Path(p).read_bytes()) for p in subprocess.check_output(['git','ls-files','experiments','src','tests/fixtures']).decode().splitlines()}
    write('historical_freeze.json',dict(starting_head=START,tags=subprocess.check_output(['git','show-ref','--tags']).decode(),files=frozen))
    # Defined before implementation: exact complete result and input; no semantic field excluded.
    write('semantic_projection.json',dict(version='phase9/semantic-projection/1',rule='Canonical UTF-8 JSON; sorted object keys; original array order. Entire claim node, graph, packet, envelope and complete validator output retained. Only separate measurement records excluded.',latency_thresholds_seconds=dict(INTERACTIVE_LAB_FEASIBLE=30,BATCH_LAB_FEASIBLE=300),material_threshold='at least 2x validation speedup on identical 5000-event full investigation with zero mismatches'))
    rows=[]
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
        # Every available historical archived claim graph, retaining revisions and hypotheses.
        from evidence_first_soc.temporal_graph.models import Graph,Case,Hypothesis
        from evidence_first_soc.investigation.models import Envelope,ClaimGraph
        from evidence_first_soc.correlation.packet import packet
        for path in sorted(Path('build').glob('**/history/history_*.json')):
            body=json.loads(path.read_bytes()); gp=path.parent/(body['snapshot_id']+'.graph')
            if not gp.exists(): continue
            g=Graph.model_validate_json(gp.read_bytes()); store=Store(path.parent.parent)
            for k,r in enumerate(body['cases']):
                c=Case.model_validate(r['case']); hs=tuple(Hypothesis.model_validate(h) for h in r['hypotheses'])
                prepared=(packet(g,c,hs,store),Envelope.model_validate(r['envelope']),ClaimGraph.model_validate(r['claims']))
                rows.append(evaluate('archive_'+path.stem+'_'+str(k),g,c,hs,store,prepared))
        # All 22 Phase-7/8 histories, every episode-intersecting case (the prior evaluation scope).
        for path in sorted(Path('build/phase7').glob('*.pickle')):
            values=pickle.loads(path.read_bytes()); g=bind(values[4] if len(values)==5 else values[0],'ANCHOR_GATED_SOFT_PROMOTION'); store=Store(values[3])
            relevant={r['event_id'] for r in values[2] if not r['benign_background']}
            for k,c in enumerate(build_cases(g)):
                if set(c.member_event_ids)&relevant:
                    rows.append(evaluate(path.stem+'_'+str(k),g,c,derive(g,c),store))
        # Six Phase-5 fixtures, byte-identical Phase-4 packets checked by existing regression.
        sys.path.insert(0,'tests/unit'); from test_investigation import fixture,NAMES
        for name in NAMES:
            store,g,c,hs=fixture(name,Path('build/phase9/fixtures')); rows.append(evaluate('phase5_'+name,g,c,hs,store))
        # Exact 200 Phase-6 controls reconstructed with original graph/case policy.
        from validate_phase6 import stress
        expected=json.loads(Path('experiments/phase6/heterogeneous_history_validation_v1/validator_stress_results.json').read_bytes())['tests']
        groups={}
        for r in expected: groups.setdefault((r['history_id'],r['case_id']),[]).append(r)
        controls=[]
        for (hid,cid),expect in groups.items():
            values=pickle.loads(Path('build/phase7',hid+'.pickle').read_bytes()); g=values[0]; store=Store(values[3]); c=next(c for c in values[1] if c.case_id==cid); hs=derive(g,c)
            p,env,cg=prepare(g,c,hs,store)
            result=stress(store,g,c,hs,env,cg); assert [dict(history_id=hid,case_id=cid,**r) for r in result]==expect
            base=next(n for n in cg.nodes if n.node_type=='CLAIM')
            controls.append(dict(history_id=hid,case_id=cid,base=dump(base),results=result,input=save('phase6_control_'+str(len(controls)),dict(graph=dump(g),case=dump(c),packet=dump(p),envelope=dump(env),claim_graph=dump(cg),store=str(store.root)))))
        write('phase6_controls.json',dict(count=200,groups=controls))
    manifest=dict(starting_head=START,projection_sha256=sha((OUT/'semantic_projection.json').read_bytes()),histories=rows,claim_count=sum(r['claims'] for r in rows),claim_graphs=len(rows),phase6_controls=200,PROVIDER_CALLS=0)
    Store.immutable_write(OUT/'golden_validation_manifest.json',canonical(manifest)); print('BASELINE SEALED',manifest['claim_count'],flush=True)
if __name__=='__main__':main()
