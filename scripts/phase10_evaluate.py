"""Replay every sealed snapshot and packet; preserve historical output bindings."""
import json,gzip,socket,gc
from pathlib import Path
from unittest.mock import patch
from phase10_baseline import OUT,write,sha
from evidence_first_soc.model_eval.packet import canonical,Packet
from evidence_first_soc.temporal_graph.models import Graph,Case
from evidence_first_soc.temporal_graph.context import GraphContext
from evidence_first_soc.temporal_graph.packet import packet
from evidence_first_soc.storage import Store

def main():
    from evidence_first_soc.claim_validation import validate_graph
    from evidence_first_soc.investigation.models import Envelope,ClaimGraph
    from evidence_first_soc.investigation.broker import EvidenceBroker
    manifest=json.loads((OUT/'golden_graph_manifest.json').read_bytes()); rows=[]; downstream=[]; mismatches=[]
    refs={}
    for r in manifest['references']: refs.setdefault(r['graph_sha256'],[]).append(r)
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
      for row in manifest['graphs']:
        data=(OUT/row['file']).read_bytes(); assert sha(data)==row['sha256'];raw=gzip.decompress(data);assert sha(raw)==row['semantic_sha256']
        g=Graph.model_validate_json(raw);store=Store(row['store'])
        owner=GraphContext(g,store)  # always performs optimized authoritative batch replay
        match=owner.canonical_bytes()==raw
        if not match:mismatches.append(row['semantic_sha256']+':graph')
        rows.append(dict(snapshot=g.snapshot.snapshot_id,events=len(g.events),semantic_match=match))
        normalized_owner=None
        from evidence_first_soc.ingest.adapters import normalize
        normalized=g.model_copy(update={'events':tuple(normalize(e.raw_reference,store.read_raw(e.raw_reference.raw_record_id)) for e in g.events)})
        for ref in refs[row['semantic_sha256']]:
            p=Path(ref['file']); data=p.read_bytes();assert sha(data)==ref['sha256']
            if not ref['sections'] or 'packet' not in ref['sections']:continue
            obj=json.loads(gzip.decompress(data)); c=Case.model_validate(obj['case']);expected=Packet.model_validate(obj['packet'])
            # The frozen packet preserves the original facts insertion order in
            # derived source_fields. Canonical graph JSON cannot preserve dict order.
            # Choose only between stored order and authoritative raw-normalizer order.
            wanted=expected.influenceability[-1]['source_fields']
            def source_fields(graph):
                return [dict(event_id=e.event_id,source_path=f.source_path,influenceability=f.influenceability.value)
                        for e in graph.events if e.event_id in c.member_event_ids for f in e.facts.values()]
            active=owner
            if source_fields(owner.graph)!=wanted:
                assert source_fields(normalized)==wanted, 'unknown historical fact order'
                if normalized_owner is None:normalized_owner=GraphContext(normalized,store)
                active=normalized_owner
            got=packet(active.graph,c,expected.current_hypotheses,store,graph_context=active)
            pm=canonical(got)==canonical(expected);vm=True
            if 'graph_result' in obj:
                env=Envelope.model_validate(obj['envelope']);cg=ClaimGraph.model_validate(obj['claim_graph'])
                valid=validate_graph(cg,owner.graph,got,EvidenceBroker(owner.graph,c,env,store))
                vm=canonical(valid)==canonical(obj['graph_result'])
            if not pm or not vm:mismatches.append(str(p)+':downstream')
            downstream.append(dict(file=str(p),packet_match=pm,validation_match=vm,packet_sha256=sha(canonical(got))))
        print(len(rows),len(g.events),len(downstream),'PASS' if match else 'FAIL',flush=True)
        write('semantic_equivalence_results.json',dict(GRAPH_SEMANTIC_MISMATCH_COUNT=sum(not r['semantic_match'] for r in rows),DOWNSTREAM_SEMANTIC_MISMATCH_COUNT=sum(not r['packet_match'] or not r['validation_match'] for r in downstream),graphs=rows,downstream=downstream,mismatches=mismatches,complete=False,PROVIDER_CALLS=0))
        del owner,normalized_owner,normalized,g;gc.collect()
    result=json.loads((OUT/'semantic_equivalence_results.json').read_bytes());result['complete']=True;write('semantic_equivalence_results.json',result)
    assert not mismatches,mismatches
if __name__=='__main__':main()
