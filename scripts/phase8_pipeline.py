"""Stage timings and downstream replay for the largest Phase-7 selected core."""
import sys, json, gzip, socket, cProfile, pstats, resource
from time import perf_counter, process_time
from unittest.mock import patch
from phase8_baseline import OUT, dump, sha, write, POLICY
from validate_phase6 import ingest_history, ROUTING_POLICY
from evidence_first_soc.routing.engine import route as legacy, canonical
from evidence_first_soc.routing.sigma import load_rules
from evidence_first_soc.temporal_graph.builder import build
from evidence_first_soc.temporal_graph.cases import build_cases
from evidence_first_soc.temporal_graph.hypotheses import derive
from evidence_first_soc.correlation.policies import bind
from evidence_first_soc.investigation import investigate
from evidence_first_soc.investigation.view import render

def main(mode):
    router=legacy
    if mode=='optimized':
        from evidence_first_soc.routing.indexed_engine import route as router
    timings={}
    def timed(name,fn):
        t=perf_counter(); x=fn(); timings[name]=perf_counter()-t; print(name,timings[name],flush=True); return x
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
        store,events,ledger,meta,stages=ingest_history('H','LARGE_FIXTURE')
        timings.update({k:sum(t for t,n in v) for k,v in stages.items()})
        run=timed('route',lambda:router(events,load_rules(),store,policy=ROUTING_POLICY))
        g=timed('graph',lambda:build(events,run.candidates,store=store))
        g=timed('anchor_binding',lambda:bind(g,POLICY))
        cases=timed('group',lambda:build_cases(g)); case=max(cases,key=lambda c:len(c.member_event_ids))
        hs=timed('hypotheses',lambda:derive(g,case))
        import evidence_first_soc.investigation as inv
        wrappers={}
        for attr,label in [('select','context_envelope'),('next_evidence','next_evidence'),('materialize','claim_evidence_graph'),('validate_graph','claim_validation'),('EvidenceBroker','broker')]:
            fn=getattr(inv,attr)
            def wrap(*args,_fn=fn,_label=label,**kw): return timed(_label,lambda:_fn(*args,**kw))
            wrappers[attr]=wrap
        profiler=cProfile.Profile()
        # Timings here are unprofiled; stage wrappers preserve the original investigate flow.
        with patch.multiple(inv,**wrappers):
            env,suggestions,claims,validation=timed('full_investigation',lambda:investigate(g,case,hs,store))
        view=timed('analyst_rendering',lambda:render(g,case,hs,env,suggestions))
        fields=dict(case=dump(case),hypotheses=[dump(h) for h in hs],envelope=dump(env),next_evidence=[dump(s) for s in suggestions],claims=dump(claims),validation=validation,rendering=view)
        hashes={k:sha(canonical(v)) for k,v in fields.items()}
        if mode=='legacy':
            write('downstream_baseline_hashes.json',hashes)
            (OUT/'golden/largest_case.next_evidence.json.gz').write_bytes(gzip.compress(canonical(fields['next_evidence']),compresslevel=1,mtime=0))
        else: assert hashes==json.loads((OUT/'downstream_baseline_hashes.json').read_bytes())
        write(mode+'_pipeline.json',dict(history='HISTORY_H_LARGE_FIXTURE',events=len(events),case_id=case.case_id,core_events=len(case.member_event_ids),stages_seconds=timings,peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,downstream_hashes=hashes,PROVIDER_CALLS=0,semantic_match=True))
if __name__=='__main__': main(sys.argv[1])
