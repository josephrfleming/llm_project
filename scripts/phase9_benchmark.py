"""Fresh-process paired validation benchmarks, including context build time."""
from collections import Counter
from contextlib import ExitStack
import argparse,cProfile,json,pstats,resource,socket,statistics,subprocess,sys
from time import perf_counter,process_time
from unittest.mock import patch
from phase9_common import *

def worker(scale,mode,repeats,profile=False):
    row=selected(scale) if scale!=10000 else json.loads((OUT/'performance_10000_manifest.json').read_bytes())
    obj,g,c,p,env,cg,b=load(row)
    from evidence_first_soc.investigation import validation as legacy
    from evidence_first_soc import claim_validation as indexed
    fn=legacy.validate_graph if mode=='legacy' else indexed.validate_graph
    samples=[]; counters={}; operations=Counter(); operation_times=Counter(); expected=obj.get('graph_result')
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
        for _ in range(repeats):
            operations.clear();operation_times.clear()
            with ExitStack() as stack:
                for owner,attr,label in [(b,'retrieve','broker_retrieval'),(b.store,'verify','raw_verifications'),(b.store,'reference','raw_metadata_deserialization'),(b.store,'read_raw','verified_raw_reads')]:
                    original=getattr(owner,attr)
                    def counted(*args,_fn=original,_label=label,**kwargs):
                        operations[_label]+=1;start=perf_counter()
                        try:return _fn(*args,**kwargs)
                        finally:operation_times[_label]+=perf_counter()-start
                    stack.enter_context(patch.object(owner,attr,counted))
                t=perf_counter(); cpu=process_time()
                result=fn(cg,g,p,b,**({'diagnostics':counters} if mode=='optimized' else {}))
            samples.append(dict(wall_seconds=perf_counter()-t,cpu_seconds=process_time()-cpu))
            if expected is not None: assert canonical(result)==canonical(expected)
        rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        if profile and not (OUT/'legacy_cprofile.json').exists():
            prof=cProfile.Profile();prof.enable();fn(cg,g,p,b);prof.disable(); stats=pstats.Stats(prof)
            functions=[dict(file=f[0],line=f[1],function=f[2],primitive_calls=v[0],calls=v[1],self_seconds=v[2],cumulative_seconds=v[3]) for f,v in stats.stats.items()]
            write('legacy_cprofile.json',dict(events=scale,functions=sorted(functions,key=lambda x:-x['cumulative_seconds'])[:70],note='Separate instrumented run; never used as benchmark timing.'))
    claims=[n for n in cg.nodes if n.node_type=='CLAIM']; vals=[s['wall_seconds'] for s in samples]; C=len(claims); E=len(g.events); G=len(g.edges)
    if mode=='legacy':
        counters=dict(full_event_scans=3*C,full_graph_edge_scans=3*C,packet_canonicalizations=2*C,missing_parent_edge_visits=sum(e.relation=='MISSING' for e in cg.edges)*len(cg.edges),event_records_scanned=3*C*E,graph_edge_records_scanned=3*C*G,cache_hits=0,
            note='Exact structural counts for this all-valid fixture: per claim visible serialization, source map, Phase-4 event map; hard/soft filters and Phase-4 edge map. JSON serialization traversals are additional.')
    counters['measured_operations']=dict(operations);counters['measured_operation_seconds']=dict(operation_times)
    print(json.dumps(dict(events=scale,fixture=row['name'],implementation=mode,claims=C,evidence_references=sum(len(n.evidence_ids) for n in claims),graph_nodes=len(cg.nodes),graph_edges=len(cg.edges),snapshot_edges=G,repeats=repeats,warmups=0,samples=samples,median_seconds=statistics.median(vals),p95_seconds=max(vals) if repeats>=3 else None,peak_rss_kib=rss,claims_per_second=C/statistics.median(vals),counters=counters,result_sha256=sha(canonical(result)))))

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--worker',nargs=2);ap.add_argument('--repeats',type=int,default=3);ap.add_argument('--scale',type=int,action='append');ap.add_argument('--profile',action='store_true');ap.add_argument('--implementation',choices=['legacy','optimized']);a=ap.parse_args()
    if a.worker:return worker(int(a.worker[0]),a.worker[1],a.repeats,a.profile)
    rows=json.loads((OUT/'performance_results.json').read_bytes()).get('rows',[]) if (OUT/'performance_results.json').exists() else []
    for scale in a.scale or [75,600,5000,10000]:
        for mode in ([a.implementation] if a.implementation else ['legacy','optimized']):
            cmd=[sys.executable,__file__,'--worker',str(scale),mode,'--repeats',str(a.repeats)]
            if scale==75 and mode=='legacy':cmd+=['--profile']
            row=json.loads(subprocess.check_output(cmd));rows=[r for r in rows if (r['events'],r['implementation'])!=(scale,mode)]+[row]
            write('performance_results.json',dict(rows=rows,PROVIDER_CALLS=0,limitations='Fresh isolated process per fixture/implementation; same serialized inputs; wall includes context build and raw verification. RSS includes input deserialization. Warm filesystem, no warmup; lightweight call counters are included in both wall measurements; p95 for three repetitions is descriptive maximum, not a tail estimate.'))
            print(scale,mode,row['median_seconds'],flush=True)
if __name__=='__main__':main()
