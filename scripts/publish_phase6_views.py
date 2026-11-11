"""Publish complete current graph/case views for stable full-history retrieval.

Rich immutable historical investigation archives remain the evaluated prefixes.
This supplements them with a complete current graph and journal for every workload.
"""
from pathlib import Path
import json
import socket
from unittest.mock import patch
from validate_phase6 import ingest_history, WORKLOADS, ROOT, OUT, ROUTING_POLICY
from evidence_first_soc.routing.engine import route
from evidence_first_soc.routing.sigma import load_rules, DEFAULT_RULES
from evidence_first_soc.routing.artifacts import save_run
from evidence_first_soc.temporal_graph.builder import build
from evidence_first_soc.temporal_graph.cases import create
from evidence_first_soc.temporal_graph.hypotheses import add_initial
from evidence_first_soc.history.navigation import publish_current
from evidence_first_soc.temporal_graph.models import Graph, Journal
from evidence_first_soc.provenance import stable_id
from evidence_first_soc.model_eval.packet import canonical

def main():
    records=[]
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')):
        for scenario,scale in WORKLOADS:
            print('Publishing',scenario,scale,flush=True)
            store,events,_,_,_=ingest_history(scenario,scale)
            replay_results=json.loads((OUT/'history_replay_results.json').read_bytes())
            expected=next(h['batches'][-1]['snapshot_id'] for h in replay_results['histories'] if h['history_id']==f'HISTORY_{scenario}_{scale}')
            existing=store.root/'graphs'/expected
            journals=sorted(existing.glob('journal_*.json'))
            journals=[p for p in journals if not p.name.endswith('.view.json')]
            if (existing/'graph.json').exists() and len(journals)==1:
                graph=Graph.model_validate_json((existing/'graph.json').read_bytes())
                journal=Journal.model_validate_json(journals[0].read_bytes())
                assert journals[0].stem==stable_id('journal',canonical(journal).decode())
                assert build(events,graph.candidates,store=store)==graph
                manifest=json.loads((existing/'routing.json').read_bytes())['manifest']
            else:
                run=route(events,load_rules(),store,policy=ROUTING_POLICY)
                manifest=save_run(run,DEFAULT_RULES,store)
                graph=build(events,run.candidates,store=store)
                journal=add_initial(graph,create(graph))
            assert graph.snapshot.snapshot_id==expected
            path=publish_current(store,graph,journal,manifest)
            # Exact construction is the same verified pipeline used in evaluation.
            records.append(dict(history_id=f'HISTORY_{scenario}_{scale}',snapshot_id=graph.snapshot.snapshot_id,
                store=str(store.root.relative_to(ROOT)),graph_bundle=str(path.relative_to(ROOT)),events=len(events),
                routing_manifest=str(Path(manifest).relative_to(ROOT))))
    (OUT/'current_view_manifest.json').write_text(json.dumps(records,sort_keys=True,indent=2)+'\n')

if __name__=='__main__': main()
