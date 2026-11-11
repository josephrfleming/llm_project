"""Compare capture with the frozen Phase-9 implementation; preserve old archives."""
import json,tempfile,socket,subprocess,types
from pathlib import Path
from unittest.mock import patch
from phase10_baseline import OUT,START,write,sha
from evidence_first_soc.storage import Store
from evidence_first_soc.history.navigation import Archive
from evidence_first_soc.temporal_graph.models import Graph
from evidence_first_soc.temporal_graph.cases import build_cases
from evidence_first_soc.temporal_graph.context import GraphContext
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.investigation.models import Budget
from evidence_first_soc.model_eval.packet import canonical

def main():
    source=subprocess.check_output(['git','show',START+':src/evidence_first_soc/history/navigation.py'])
    legacy=types.ModuleType('phase9_navigation');exec(compile(source,'<frozen-phase9-navigation>','exec'),legacy.__dict__)
    rows=[]
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
      for folder in sorted({p.parent for p in Path('build').glob('**/history/history_*.json')}):
        bodies=sorted([(p,json.loads(p.read_bytes())) for p in folder.glob('history_*.json')],key=lambda x:x[1]['sequence'])
        with tempfile.TemporaryDirectory(prefix='archive-replay-',dir='build/phase10') as root:
          store=Store(Path(root)/'optimized');reference=Store(Path(root)/'legacy');archive=Archive(store);oracle=legacy.Archive(reference);original=Store(folder.parent)
          for path,body in bodies:
            g=Graph.model_validate_json((folder/(body['snapshot_id']+'.graph')).read_bytes())
            for e in g.events:
                raw=original.read_raw(e.raw_reference.raw_record_id)
                store.save_raw(e.raw_reference,raw);reference.save_raw(e.raw_reference,raw)
            events=tuple(normalize(e.raw_reference,store.read_raw(e.raw_reference.raw_record_id)) for e in g.events)
            g=g.model_copy(update={'events':events});ctx=GraphContext(g,store)
            budget=Budget.model_validate(body['cases'][0]['envelope']['budget'])
            expected=oracle.capture(g,build_cases(g),event_index=body['event_index'],timestamp=body['timestamp'],budget=budget)
            got=archive.capture(ctx.graph,build_cases(ctx.graph),event_index=body['event_index'],timestamp=body['timestamp'],budget=budget,graph_context=ctx)
            match=canonical(got)==canonical(expected)
            rows.append(dict(file=str(path),historical_sha256=sha(path.read_bytes()),phase9_capture_sha256=sha(canonical(expected)),phase10_capture_sha256=sha(canonical(got)),match=match,cases=len(body['cases'])))
            assert match,str(path)
    write('historical_replay_results.json',dict(snapshots=rows,mismatch_count=sum(not r['match'] for r in rows),oracle_head=START,oracle_source_sha256=sha(source),note='Complete current capture bodies compared with Phase-9 code on identical snapshot histories. Stored Phase-6 bodies retain their older implementation hashes and IDs and are never regenerated in place; their original bytes are separately frozen and verified.',PROVIDER_CALLS=0))
    print(len(rows),'Phase-9/10 historical capture bodies matched')
if __name__=='__main__':main()
