"""Post-selection context/performance measurements, never policy tuning."""
import json, pickle, socket, statistics, resource
from pathlib import Path
from time import perf_counter
from unittest.mock import patch
from validate_phase7 import *
from evidence_first_soc.investigation import investigate
from evidence_first_soc.temporal_graph.hypotheses import derive

def main():
    selected=json.loads((OUT/'selection.json').read_bytes())['selected_policy']
    bridge=json.loads((OUT/'bridge_analysis.json').read_bytes()); bridge['development']=[]
    context=json.loads((OUT/'context_preservation_results.json').read_bytes()); context['selected_development_all_cases']=[]
    perf=json.loads((OUT/'performance_results.json').read_bytes()); perf['full_investigation']=[]
    bindings=[]; movement=[]
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')) as net,patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')) as net2:
      for scenario,scale in WORKLOADS:
        hid=f'HISTORY_{scenario}_{scale}'; print(hid,flush=True)
        original,baseline,ledger,store_path=pickle.loads((WORK/(hid+'.pickle')).read_bytes()); store=Store(store_path)
        assert build(original.events,original.candidates,store=store)==original
        for policy in POLICIES:
            graph=bind(original,policy); cases=build_cases(graph)
            for case in cases:
                if len(case.member_event_ids)>1: bridge['development'].append(dict(history_id=hid,policy_name=policy,case_id=case.case_id,**analysis(graph,case)))
            bindings.append(dict(history_id=hid,policy=graph.snapshot.grouping_policy_version,snapshot=graph.snapshot.model_dump(mode='json'),ground_truth_ledger_version='phase6-ground-truth-ledger/v1',cases=[dict(case_id=c.case_id,members=c.member_event_ids) for c in cases]))
        graph=bind(original,selected); cases=build_cases(graph); index=ContextIndex(graph)
        ctx=context_metrics(graph,cases,baseline,ledger,store,all_cases=True); context['selected_development_all_cases'].append(dict(history_id=hid,**ctx))
        # Association movement is directional (case core -> former core nonmember).
        # Automatic contextual disclosure and full-snapshot broker accessibility are distinct.
        prior={i:set(c.member_event_ids) for c in baseline for i in c.member_event_ids}; removed_total=0; available_total=0; raw_verified=set()
        for case in cases:
            core=set(case.member_event_ids); removed=set.union(*(prior[i] for i in core))-core
            entries=index.retrieve(case,(),Budget()); available={e.event_id for e in entries}
            removed_total+=len(removed); available_total+=len(removed&available); raw_verified.update(removed)
        assert all(store.verify(e.raw_reference.raw_record_id) for e in graph.events if e.event_id in raw_verified)
        movement.append(dict(history_id=hid,former_core_noncore_associations=removed_total,automatically_contextual=available_total,removed_unique_events=len(raw_verified),raw_snapshot_retrievable_unique_events=len(raw_verified),note='Some old transitive false associations lack direct relevance and are not automatically selected; every event remains broker-addressable in CONTEXTUAL_EVIDENCE. Attack-relevant movement is measured separately.'))
        largest=max(cases,key=lambda c:len(c.member_event_ids)); t=perf_counter(); hs=derive(graph,largest); env,suggestions,claims,validation=investigate(graph,largest,hs,store); elapsed=perf_counter()-t
        assert validation['evidentially_valid']
        perf['full_investigation'].append(dict(history_id=hid,fixture_events=len(graph.events),core_events=len(largest.member_event_ids),seconds=elapsed,scope='largest selected core, including hypothesis derivation; Phase-6 maximum is any episode-intersecting case'))
        print('investigate',elapsed,flush=True)
      assert net.call_count==net2.call_count==0
    context['core_to_context_movement']=movement
    write('bridge_analysis.json',bridge); write('context_preservation_results.json',context)
    perf['peak_rss_kib']=max(perf['peak_rss_kib'],resource.getrusage(resource.RUSAGE_SELF).ru_maxrss); write('performance_results.json',perf)
    write('development_case_bindings.json',bindings)
    current=json.loads((OUT/'heldout_results.json').read_bytes())['aggregate']; previous=json.loads((OUT/'replay_correction_record.json').read_bytes())
    assert current==previous['first_pass_heldout_aggregate']; previous['quality_identical_after_replay_repair']=True; write('replay_correction_record.json',previous)
if __name__=='__main__': main()
