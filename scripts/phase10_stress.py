"""Bounded inert graph patterns, repeat claims and immutable revisions."""
import json,socket,sys,tracemalloc
from pathlib import Path
from datetime import datetime,timedelta,timezone
from unittest.mock import patch
from phase10_baseline import OUT,write,sha
from phase10_benchmark import legacy_build
from evidence_first_soc.storage import Store
from evidence_first_soc.ingest import ingest_file
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.temporal_graph.context import GraphContext,GraphDraft
from evidence_first_soc.temporal_graph.models import Graph
from evidence_first_soc.temporal_graph.cases import build_cases
from evidence_first_soc.temporal_graph.hypotheses import derive
from evidence_first_soc.correlation.policies import bind
from evidence_first_soc.temporal_graph.packet import packet
from evidence_first_soc.correlation.packet import packet as legacy_packet
from evidence_first_soc.model_eval.packet import canonical
from evidence_first_soc.investigation.context import select
from evidence_first_soc.claim_validation.pipeline import investigate

def main():
    rows=[];policy='ANCHOR_GATED_SOFT_PROMOTION';now=datetime(2026,1,1,tzinfo=timezone.utc)
    patterns=['many_events_one_host','dense_shared_destination','many_process_children','many_contextual_nonmembers','many_claims_shared_graph','large_case_small_context','small_case_large_graph','many_snapshot_revisions']
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
      for name in patterns:
        root=Path('build/phase10/stress')/name;root.mkdir(parents=True,exist_ok=True);store=Store(root/'store');native=[]
        for i in range(96):
            host='one' if name not in ['small_case_large_graph'] or i<2 else 'host'+str(i)
            guid='root' if name in ['large_case_small_context','many_claims_shared_graph'] or i<2 else 'process'+str(i)
            fields=dict(UtcTime=(now+timedelta(seconds=i if name!='many_contextual_nonmembers' else i*20)).isoformat(),MachineGuid=host,BootId='boot',ProcessGuid=guid,User='user',DestinationIp='203.0.113.10')
            if name=='many_process_children' and i:fields['ParentProcessGuid']='root'
            native.append(dict(EventID=1 if i%2==0 or name=='many_process_children' else 3,EventRecordID=str(i),Computer=host,EventData=fields))
        p=root/'events.jsonl';p.write_text(''.join(json.dumps(x)+'\n' for x in native))
        with patch('evidence_first_soc.ingest.now',return_value=now):refs=ingest_file(p,'sysmon','stress',store)
        events=tuple(normalize(r,store.read_raw(r.raw_record_id)) for r in refs)
        old=bind(legacy_build(events,store=store),policy);ctx=GraphContext.from_events(events,store=store,policy=policy);assert old==ctx.graph
        c=max(build_cases(old),key=lambda c:len(c.member_event_ids));hs=derive(old,c)
        assert packet(ctx.graph,c,hs,store,graph_context=ctx)==legacy_packet(old,c,hs,store)
        assert select(ctx.graph,c,hs,index=ctx.context_index())==select(old,c,hs)
        repetitions=12 if name=='many_claims_shared_graph' else 1
        hashes=[]
        for _ in range(repetitions):
            result=investigate(ctx.graph,c,hs,store,graph_context=ctx)
            hashes.append(sha(canonical([x.model_dump(mode='json') if hasattr(x,'model_dump') else [i.model_dump(mode='json') for i in x] if isinstance(x,tuple) else x for x in result])))
        assert len(set(hashes))==1
        revisions=[]
        if name=='many_snapshot_revisions':
            for n in range(8,97,8):
                draft=GraphDraft()
                for event in events[:n]:draft.add_event(event)
                revision=draft.freeze_snapshot(store=store,policy=policy);assert revision.graph==bind(legacy_build(events[:n],store=store),policy)
                revisions.append(revision)
            assert len({r.graph.snapshot.snapshot_id for r in revisions})==12
            for a,b in zip(revisions,revisions[1:]):
                try:a.assert_graph(b.graph)
                except ValueError:pass
                else:raise AssertionError('historical context leak')
        rows.append(dict(pattern=name,events=len(events),nodes=len(old.nodes),edges=len(old.edges),case_events=len(c.member_event_ids),investigations=repetitions,revisions=len(revisions),semantic_match=True,source_sha256=sha(p.read_bytes())))
        print(name,'PASS',flush=True)
    write('stress_results.json',dict(patterns=rows,failed=0,PROVIDER_CALLS=0))
if __name__=='__main__':main()
