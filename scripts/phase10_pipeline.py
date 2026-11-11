"""Same Phase-9 full workload with one authoritative snapshot construction."""
import socket,json,resource
from time import perf_counter
from unittest.mock import patch
from phase10_baseline import OUT,write,sha
from validate_phase6 import ingest_history,ROUTING_POLICY
from evidence_first_soc.routing.indexed_engine import route
from evidence_first_soc.routing.sigma import load_rules
from evidence_first_soc.temporal_graph import context as contexts
from evidence_first_soc.temporal_graph.context import GraphContext
from evidence_first_soc.temporal_graph.builder import build
from evidence_first_soc.correlation import policies
from evidence_first_soc.temporal_graph.cases import build_cases
from evidence_first_soc.temporal_graph.hypotheses import derive
from evidence_first_soc.claim_validation import pipeline as inv
from evidence_first_soc.investigation.view import render
from evidence_first_soc.routing.engine import canonical

def main():
    ts={}
    def timed(k,fn):
        t=perf_counter();x=fn();ts[k]=perf_counter()-t;print(k,ts[k],flush=True);return x
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
        store,events,ledger,meta,stages=ingest_history('H','LARGE_FIXTURE');ts.update({k:sum(t for t,n in v) for k,v in stages.items()})
        run=timed('route',lambda:route(events,load_rules(),store,policy=ROUTING_POLICY))
        original=policies.bind
        with patch.object(contexts,'build',lambda *a,**kw:timed('graph',lambda:build(*a,**kw))),patch.object(policies,'bind',lambda *a,**kw:timed('anchor_binding',lambda:original(*a,**kw))):
            owner=timed('snapshot_construction',lambda:GraphContext.from_events(events,run.candidates,store=store,policy='ANCHOR_GATED_SOFT_PROMOTION'))
        ts['snapshot_context_setup']=ts['snapshot_construction']-ts['graph']-ts['anchor_binding']
        g=owner.graph;cases=timed('group',lambda:build_cases(g));case=max(cases,key=lambda c:len(c.member_event_ids));hs=timed('hypotheses',lambda:derive(g,case))
        wrappers={}
        for attr,label in [('select','context_envelope'),('next_evidence','next_evidence'),('materialize','claim_evidence_graph'),('validate_graph','claim_validation'),('EvidenceBroker','broker')]:
            fn=getattr(inv,attr)
            def wrap(*a,_fn=fn,_label=label,**kw):return timed(_label,lambda:_fn(*a,**kw))
            wrappers[attr]=wrap
        with patch.multiple(inv,**wrappers):env,ss,cg,valid=timed('full_investigation',lambda:inv.investigate(g,case,hs,store,graph_context=owner))
        view=timed('analyst_rendering',lambda:render(g,case,hs,env,ss))
        def dump(x):return x.model_dump(mode='json')
        fields=dict(case=dump(case),hypotheses=[dump(h) for h in hs],envelope=dump(env),next_evidence=[dump(s) for s in ss],claims=dump(cg),validation=valid,rendering=view)
        hashes={k:sha(canonical(v)) for k,v in fields.items()}
        before=json.loads(Path('experiments/phase9/claim_validation_optimization_v1/full_pipeline_profile.json').read_bytes())['phase9']
        assert hashes==before['downstream_hashes']
        total=sum(ts[k] for k in ['ingest','normalize','route','snapshot_construction','group','hypotheses','full_investigation','analyst_rendering'])
        write('full_pipeline_profile.json',dict(phase9=before,phase10=dict(stages_seconds=ts,total_pipeline_seconds=total,peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,downstream_hashes=hashes),downstream_exact=True,PROVIDER_CALLS=0))
from pathlib import Path
if __name__=='__main__':main()
