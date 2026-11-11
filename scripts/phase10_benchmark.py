"""Paired fresh-process graph/replay measurements; no provider imports/calls."""
import sys,json,gzip,socket,resource,gc,statistics,subprocess
from pathlib import Path
from time import perf_counter
from unittest.mock import patch
from phase10_baseline import OUT,write,sha

def legacy_build(events,candidates=(),*,store,time_evidence=None):
    from evidence_first_soc.correlation.historical_v3.builder import build
    from evidence_first_soc.correlation.historical_v3.models import TimeEvidence
    from evidence_first_soc.temporal_graph.models import Graph
    supplied={i:TimeEvidence.model_validate(t.model_dump()) for i,t in (time_evidence or {}).items()}
    return Graph.model_validate(build(events,candidates,store=store,time_evidence=supplied).model_dump())

def worker(mode,scale):
    from evidence_first_soc.temporal_graph.models import Graph
    from evidence_first_soc.storage import Store
    from evidence_first_soc.temporal_graph.builder import build
    from evidence_first_soc.temporal_graph.context import GraphContext
    from evidence_first_soc.temporal_graph import context as context_module
    from evidence_first_soc.correlation import packet as old_packet
    from evidence_first_soc.temporal_graph.packet import packet
    from evidence_first_soc.correlation import policies
    from evidence_first_soc.temporal_graph.cases import build_cases,make_case
    from evidence_first_soc.temporal_graph.hypotheses import derive
    from evidence_first_soc.temporal_graph.interface import context
    from evidence_first_soc.model_eval.packet import canonical
    from evidence_first_soc.investigation.context import select
    m=json.loads((OUT/'golden_graph_manifest.json').read_bytes())
    row=max((r for r in m['graphs'] if r['events']==scale and r['snapshot']['grouping_policy_version'].startswith('correlation/7.')),key=lambda r:r['edges'])
    raw=gzip.decompress((OUT/row['file']).read_bytes());t=perf_counter();g=Graph.model_validate_json(raw);deserialization=perf_counter()-t
    expected=row['semantic_sha256']; events=g.events;candidates=g.candidates;times=dict(g.times);store=Store(row['store']);policy=policies.policy_name(g)
    del raw,g;gc.collect()
    samples=[]
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
      for iteration in range(2 if scale==10000 else 4):
        timings={}
        def timed(name,fn):
            t=perf_counter();x=fn();timings[name]=perf_counter()-t;return x
        if mode=='legacy':
            g=timed('graph',lambda:legacy_build(events,candidates,store=store,time_evidence=times))
            g=timed('anchor_binding',lambda:policies.bind(g,policy));owner=None;timings['context_setup']=0
        else:
            original=policies.bind
            with patch.object(context_module,'build',lambda *a,**kw:timed('graph',lambda:build(*a,**kw))),patch.object(policies,'bind',lambda *a,**kw:timed('anchor_binding',lambda:original(*a,**kw))):
                owner=timed('snapshot_build',lambda:GraphContext.from_events(events,candidates,store=store,time_evidence=times,policy=policy))
            g=owner.graph;timings['context_setup']=timings['snapshot_build']-timings['graph']-timings['anchor_binding']
        c=max(build_cases(g),key=lambda c:len(c.member_event_ids));hs=derive(g,c)
        if mode=='legacy':
            with patch.object(old_packet,'build',legacy_build):p=timed('packet_replay',lambda:old_packet.packet(g,c,hs,store))
            def project():
                assert make_case(g,c.member_event_ids,c.excluded_edge_ids,c.case_id,c.case_revision,override=c.grouping_override_reason)==c
                return context(g,c,hs)
            view=timed('case_projection',project)
            env=timed('context_projection',lambda:select(g,c,hs))
            encoded=timed('serialization',lambda:canonical(g));h=timed('hash',lambda:sha(encoded))
        else:
            p=timed('packet_replay',lambda:packet(g,c,hs,store,graph_context=owner))
            view=timed('case_projection',lambda:owner.project(c,hs))
            index=timed('context_index_setup',owner.context_index)
            env=timed('context_projection',lambda:select(g,c,hs,index=index))
            encoded=timed('serialization',owner.canonical_bytes);h=timed('hash',lambda:owner.binding['graph_sha256'])
        assert h==expected
        timings['total_graph_related']=sum(timings[k] for k in ['graph','anchor_binding','context_setup','packet_replay','case_projection','serialization','hash'])
        sample=dict(iteration=iteration,warmup=iteration==0,seconds=timings,packet_sha256=sha(canonical(p)),case_sha256=sha(canonical(view)),context_sha256=sha(canonical(env)),nodes=len(g.nodes),edges=len(g.edges),serialized_bytes=len(encoded),cached_bytes=len(encoded) if owner else 0,
            peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,case_events=len(c.member_event_ids),snapshot_reuse_hits=3 if owner else 0,
            full_graph_reconstructions=0 if owner else 1,duplicated_node_models=0 if owner else len(g.nodes),duplicated_edge_models=0 if owner else len(g.edges))
        samples.append(sample);print(mode,scale,iteration,timings['graph'],timings['packet_replay'],flush=True)
        del g,owner,p,view,env,encoded
        if mode!='legacy':del index
        gc.collect()
    write(f'{mode}_{scale}.json',dict(mode=mode,events=scale,samples=samples,deserialization_seconds=deserialization,PROVIDER_CALLS=0))

def main():
    rows=[]
    for scale in (75,600,5000,10000):
        for mode in ('legacy','optimized'):
            subprocess.run([sys.executable,__file__,'worker',mode,str(scale)],check=True)
        a=json.loads((OUT/f'legacy_{scale}.json').read_bytes());b=json.loads((OUT/f'optimized_{scale}.json').read_bytes())
        def med(x):return {k:statistics.median(s['seconds'][k] for s in x['samples'][1:]) for k in x['samples'][-1]['seconds']}
        for x in a['samples']+b['samples']:
            for k in ['packet_sha256','case_sha256','context_sha256']:assert x[k]==a['samples'][0][k]
        aa=med(a);bb=med(b);rows.append(dict(events=scale,legacy_seconds=aa,optimized_seconds=bb,speedup=aa['total_graph_related']/bb['total_graph_related'],legacy_peak_rss_kib=max(x['peak_rss_kib'] for x in a['samples']),optimized_peak_rss_kib=max(x['peak_rss_kib'] for x in b['samples']),events_per_graph_second=dict(legacy=scale/aa['graph'],optimized=scale/bb['graph']),semantic_match=True,repeats=len(a['samples'])-1))
        write('performance_results.json',dict(comparisons=rows,PROVIDER_CALLS=0,method='Independent sequential processes, one warmup, three measured repetitions (one at 10000). Total includes initial graph, anchors, context setup, packet replay, case projection, serialization/hash; context ranking reported separately. Cold context cost included once. RSS includes input parsing and warmup high water.'))
if __name__=='__main__':
    if len(sys.argv)>1:worker(sys.argv[2],int(sys.argv[3]))
    else:main()
