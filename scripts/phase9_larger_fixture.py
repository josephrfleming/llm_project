"""10000-event performance-only fixture: exact Phase-8 source records, no truth labels."""
import pickle,socket,json
from pathlib import Path
from unittest.mock import patch
from phase9_baseline import *
from evidence_first_soc.temporal_graph.builder import build
from evidence_first_soc.routing.indexed_engine import route
from evidence_first_soc.routing.models import RoutingPolicy
from evidence_first_soc.routing.sigma import load_rules

def main():
    values=pickle.loads(Path('build/phase8/PERFORMANCE_10000.pickle').read_bytes());store=Store(values[3]);events=values[0].events
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
        run=route(events,load_rules(),store,policy=RoutingPolicy(max_events=10000));print('route complete',flush=True)
        g=bind(build(events,run.candidates,store=store),'ANCHOR_GATED_SOFT_PROMOTION');print('graph complete',len(g.edges),flush=True)
        c=max(build_cases(g),key=lambda c:len(c.member_event_ids));hs=derive(g,c);p,env,cg=prepare(g,c,hs,store)
        # Prospective performance-only cap; identical full evidence and hypotheses.
        keep={n.node_id for n in sorted(cg.nodes,key=lambda n:n.node_id) if n.node_type=='CLAIM'}
        keep=set(sorted(keep)[:16])
        nodes=tuple(n for n in cg.nodes if n.node_type!='CLAIM' or n.node_id in keep)
        ids={n.node_id for n in nodes}
        cg=cg.model_copy(update={'nodes':nodes,'edges':tuple(e for e in cg.edges if e.source in ids and e.target in ids)})
        row=dict(name='PERFORMANCE_10000',events=10000,claims=sum(n.node_type=='CLAIM' for n in cg.nodes),derivation='Unmodified Phase-8 performance-only normalized events and raw store; INDEXED_V1 routing; selected largest case, unchanged policy; performance-only claim volume fixed prospectively to first 16 claim IDs in lexical order, retaining all other node types and edges with retained endpoints.',**save('PERFORMANCE_10000',dict(graph=dump(g),case=dump(c),packet=dump(p),envelope=dump(env),claim_graph=dump(cg),store=str(store.root))))
        write('performance_10000_manifest.json',row)
if __name__=='__main__':main()
