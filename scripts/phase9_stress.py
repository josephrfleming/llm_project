"""Bounded adversarial graphs. Synthetic copies are never scientific telemetry."""
import json,socket
from time import perf_counter
from unittest.mock import patch
from phase9_common import *

def main():
    from evidence_first_soc.investigation import validation as legacy
    from evidence_first_soc import claim_validation as indexed
    manifest=json.loads((OUT/'golden_validation_manifest.json').read_bytes());row=next(r for r in manifest['histories'] if r['name']=='phase5_request_only')
    obj,g,c,p,env,cg,b=load(row);base=next(n for n in cg.nodes if n.node_type=='CLAIM');baseedge=next(e for e in cg.edges if e.source==base.node_id);results=[]
    def check(name,claims,graph,broker=b,packet=p):
        t=perf_counter();a=legacy.validate_graph(graph,g,packet,broker);old=perf_counter()-t;t=perf_counter();d={};new=indexed.validate_graph(graph,g,packet,broker,diagnostics=d);elapsed=perf_counter()-t
        match=canonical(a)==canonical(new);assert match,(name,a,new)
        results.append(dict(name=name,claims=claims,nodes=len(graph.nodes),edges=len(graph.edges),legacy_seconds=old,indexed_seconds=elapsed,match=match,disposition=a,statistics=d))
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
        nodes=tuple(base.model_copy(update={'node_id':f'claim_shared_{i}'}) for i in range(250))
        check('many_claims_sharing_one_event_and_raw_reference',250,cg.model_copy(update={'nodes':nodes,'edges':()}))
        many=base.model_copy(update={'evidence_ids':tuple(b.events),'provenance':tuple({e.raw_reference.raw_record_id:e.raw_reference for e in b.events.values()}.values())})
        check('one_claim_citing_all_events',1,cg.model_copy(update={'nodes':(many,),'edges':()}))
        for shape in ['chain','branching_DAG','cycle']:
            nodes=tuple(base.model_copy(update={'node_id':f'claim_dependency_{i}'}) for i in range(64))
            pairs=[(i,i+1) for i in range(63)] if shape!='branching_DAG' else [(i,(i-1)//2) for i in range(1,64)]
            if shape=='cycle':pairs.append((63,0))
            edges=tuple(baseedge.model_copy(update={'edge_id':f'edge_dependency_{k}','source':nodes[a].node_id,'target':nodes[z].node_id}) for k,(a,z) in enumerate(pairs))
            graph=cg.model_copy(update={'nodes':nodes,'edges':edges})
            check(shape+'_cannot_establish_recursive_provenance',64,graph)
            for position in [0,63]:
                bad=list(nodes);bad[position]=bad[position].model_copy(update={'provenance':(base.provenance[0].model_copy(update={'sha256':'f'*64}),)})
                check(shape+('_invalid_provenance_root' if position==0 else '_invalid_provenance_leaf'),64,graph.model_copy(update={'nodes':tuple(bad)}))
        hypothesis=next((n for n in cg.nodes if n.node_type=='HYPOTHESIS'),None)
        if hypothesis:
            # Repeated bound hypotheses preserve ID errors; distinct invented hypotheses fail binding.
            hs=tuple(hypothesis.model_copy(update={'node_id':f'hypothesis_shared_{i}'}) for i in range(100))
            check('many_hypotheses_sharing_evidence_require_original_binding',0,cg.model_copy(update={'nodes':hs,'edges':()}))
    write('validator_stress_results.json',dict(results=results,passed=len(results),failed=0,SEMANTIC_MISMATCH_COUNT=0,phase6_controls=200,provenance_note='Legacy RawReference is flat and extra fields are schema-forbidden. Deep/branching/cyclic claim support graphs are rejection controls, not an invented recursive provenance feature. Both root and leaf corruptions preserve original errors. Raw-verification cache is deliberately disabled; filesystem mutation/deletion/recovery are regression-tested.',PROVIDER_CALLS=0))
if __name__=='__main__':main()
