"""600-event diagnostic line timings and dedup counts on the frozen builder."""
import sys,json,gzip,linecache,socket
from time import perf_counter
from collections import defaultdict,Counter
from unittest.mock import patch
from phase10_baseline import OUT,write
from phase10_benchmark import legacy_build
from evidence_first_soc.temporal_graph.models import Graph
from evidence_first_soc.storage import Store
m=json.loads((OUT/'golden_graph_manifest.json').read_bytes());r=next(r for r in m['graphs'] if r['events']==600)
g=Graph.model_validate_json(gzip.decompress((OUT/r['file']).read_bytes()));store=Store(r['store']);stats=defaultdict(lambda:[0,0.]);frames={};counts=Counter()
def trace(frame,event,arg):
    path=frame.f_code.co_filename
    if not path.endswith('/historical_v3/builder.py'):return None
    now=perf_counter();key=id(frame)
    if event=='call':
        if frame.f_code.co_name=='node':
            counts['node_calls']+=1
            counts['node_dedup_hits']+=frame.f_locals['nid'] in frame.f_locals.get('nodes',{})
            counts['node_support_items']+=len(frame.f_locals['support'])
        if frame.f_code.co_name=='edge':counts['edge_calls']+=1;counts['edge_support_items']+=len(frame.f_locals['support'])
        if frame.f_code.co_name=='refs':counts['provenance_events_processed']+=len(frame.f_locals['events'])
    if event in ('line','return'):
        previous=frames.pop(key,None)
        if previous:
            old,t=previous;stats[old][1]+=now-t
        if event=='line':
            loc=(path,frame.f_lineno,frame.f_code.co_name);stats[loc][0]+=1;frames[key]=(loc,perf_counter())
    return trace
with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
    sys.settrace(trace)
    try: result=legacy_build(g.events,g.candidates,store=store,time_evidence=dict(g.times))
    finally:sys.settrace(None)
counts['edge_overwrites']=counts['edge_calls']-len(result.edges)
write('legacy_line_profile.json',dict(events=600,counts=dict(counts),lines=[dict(file=p,line=n,function=f,invocations=v[0],inclusive_seconds=v[1],source=linecache.getline(p,n).strip()) for (p,n,f),v in sorted(stats.items(),key=lambda kv:-kv[1][1])],note='Diagnostic sys.settrace overhead included; nested inclusive line timings overlap. Node dedup hits inspected at function entry; edge overwrites are edge call count minus final canonical edge count. Not benchmark timing.',PROVIDER_CALLS=0))
