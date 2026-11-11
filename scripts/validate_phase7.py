"""Offline, prospectively frozen deterministic correlation evaluation."""
import json, pickle, socket, hashlib, resource, argparse, statistics, subprocess
from collections import Counter, defaultdict
from math import comb
from pathlib import Path
from time import perf_counter
from datetime import datetime, timezone
from unittest.mock import patch
import networkx as nx
from phase7_diagnose import ROOT, OUT, WORK, write
from phase7_freeze import CRITERION
from validate_phase6 import WORKLOADS, ROUTING_POLICY, NOW
from evidence_first_soc.correlation.policies import POLICIES, bind, evaluate, hard_components, family, analysis
from evidence_first_soc.temporal_graph.cases import build_cases, topology
from evidence_first_soc.temporal_graph.builder import build, canonical
from evidence_first_soc.history.metrics import quality, selection, contextual
from evidence_first_soc.investigation.context import ContextIndex, select
from evidence_first_soc.investigation.models import Budget
from evidence_first_soc.investigation.broker import EvidenceBroker
from evidence_first_soc.ingest import ingest_file
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.storage import Store
from evidence_first_soc.routing.engine import route
from evidence_first_soc.routing.sigma import load_rules

def metrics(graph,cases,ledger):
    q=quality(cases,ledger); truth={r['event_id']:r['episode_id'] for r in ledger}; attack={r['episode_id'] for r in ledger if not r['benign_background']}
    populations=Counter(truth.values()); assignments=defaultdict(list); sizes=[]; benign_absorbed=0; episode_cases=0; max_eps=0
    _,hard=hard_components(graph); hard_id={i:k for k,c in enumerate(nx.connected_components(hard)) for i in c}
    soft_joined=set(); weak_bridges=0
    if graph.snapshot.grouping_policy_version=='grouping/3.0.0': net,es=topology(graph)
    else: net,es,_,_=evaluate(graph)
    for c in cases:
        ids=c.member_event_ids; counts=Counter(truth[i] for i in ids); eps=set(counts)&attack; sizes.append(len(ids)); max_eps=max(max_eps,len(eps))
        if len(eps)>1: episode_cases+=1
        if eps: benign_absorbed+=sum(counts[x] for x in counts if x not in attack)
        for ep,n in counts.items(): assignments[ep].append((n,len(ids)))
        for ep in eps:
            if len(eps)>1 and len({hard_id[i] for i in ids if truth[i] in eps})>1: soft_joined.add(ep)
        for a,b in nx.bridges(net.subgraph(ids)):
            if not any(e.hardness=='HARD_OBSERVED_OR_DETERMINISTIC' for e in es[tuple(sorted((a,b)))]): weak_bridges+=1
    p=q['pairwise_precision'] or 0; r=q['pairwise_recall'] or 0
    q.update(pairwise_f1=2*p*r/(p+r) if p+r else 0,episode_completeness_mean=statistics.mean(q['episode_completeness'].values()),
        fragmented_episode_count=sum(len(assignments[ep])>1 for ep in attack),
        exact_episode_recovery_count=sum(assignments[ep]==[(populations[ep],populations[ep])] for ep in attack),
        attack_episode_count=len(attack),maximum_core_case_size=max(sizes),median_core_case_size=statistics.median(sizes),
        weak_only_bridge_count=weak_bridges,cases_containing_multiple_attack_episodes=episode_cases,
        synthetic_episodes_joined_through_only_soft_paths=len(soft_joined),maximum_true_episodes_in_case=max_eps,
        benign_events_absorbed_into_episode_cores=benign_absorbed)
    return q

def aggregate(rows):
    fields=['events','cases','true_positive_pairs','predicted_pairs','true_pairs','over_merge_count','fragmented_episode_count','exact_episode_recovery_count','attack_episode_count','weak_only_bridge_count','cases_containing_multiple_attack_episodes','synthetic_episodes_joined_through_only_soft_paths','benign_events_absorbed_into_episode_cores']
    result={f:sum(r[f] for r in rows) for f in fields}; p=result['true_positive_pairs']/result['predicted_pairs'] if result['predicted_pairs'] else 0; r=result['true_positive_pairs']/result['true_pairs']
    result.update(pairwise_precision=p,pairwise_recall=r,pairwise_f1=2*p*r/(p+r) if p+r else 0,
        case_purity=sum(x['case_purity']*x['cases'] for x in rows)/result['cases'],
        episode_completeness=sum(sum(x['episode_completeness'].values()) for x in rows)/result['attack_episode_count'],
        maximum_core_case_size=max(x['maximum_core_case_size'] for x in rows),maximum_true_episodes_in_case=max(x['maximum_true_episodes_in_case'] for x in rows))
    return result

def context_metrics(graph,cases,baseline,ledger,store,all_cases=False):
    t=perf_counter(); index=ContextIndex(graph); index_seconds=perf_counter()-t
    by_id={r['event_id']:r for r in ledger}; old={i:set(c.member_event_ids) for c in baseline for i in c.member_event_ids}; attack_ids={i for i,r in by_id.items() if not r['benign_background']}
    counts=Counter(); budgets={str(b):Counter() for b in (5,10,20,40)}; index_rows=[]; moved_unique=set(); recovered_unique=set()
    for case in cases:
        core=set(case.member_event_ids)
        if not all_cases and not core&attack_ids: continue
        entries=index.retrieve(case,(),Budget()); available={e.event_id for e in entries}
        episodes={by_id[i]['episode_id'] for i in core}
        relevant={i for i,r in by_id.items() if r['episode_id'] in episodes and i not in core}
        removed=set.union(*(old[i] for i in core))-core
        moved=removed&relevant; moved_unique.update(moved); recovered_unique.update(moved&available)
        counts.update(relevant_noncore=len(relevant),relevant_noncore_available=len(relevant&available),
            relevant_core_to_context_associations=len(moved),relevant_core_to_context_available=len(moved&available),
            contextual_associations=len(entries),irrelevant_context_inclusion=len(available-relevant),
            raw_reference_count=sum(bool(e.provenance) for e in entries),verified_rejected_bridges=sum(bool(e.bridge_evidence) for e in entries))
        assert all(e.retrieval_reasons and e.nonmembership_reasons and e.provenance and e.relevance_basis for e in entries)
        for b in budgets:
            shown,_=selection(entries,int(b)); row=contextual(case,entries,ledger,shown)
            budgets[b].update({k:row[k] for k in ('relevant_contextual_events_in_history','relevant_contextual_events_available','relevant_contextual_events_selected','irrelevant_contextual_events_selected','deferred_contextual_events')})
        if core&attack_ids:
            # Actual broker retrieval of every available relevant event (including deferred).
            envelope=select(graph,case,index=index)
            broker=EvidenceBroker(graph,case,envelope,store,raw_permitted=True)
            for eid in relevant&available:
                result=broker.retrieve('event_id',eid,level=5); assert result.state in ('AVAILABLE','AVAILABLE_CONTEXT_ONLY')
                counts['analyst_retrieved_relevant_raw']+=1
        index_rows.append(dict(case_id=case.case_id,context_entries=len(entries),relevant_noncore=len(relevant),available_relevant=len(relevant&available)))
    return dict(**counts,relevant_noncore_context_recall=counts['relevant_noncore_available']/counts['relevant_noncore'] if counts['relevant_noncore'] else 1,
        contextual_raw_reference_coverage=counts['raw_reference_count']/counts['contextual_associations'] if counts['contextual_associations'] else 1,
        relevant_events_moved_core_to_context=len(moved_unique),relevant_moved_events_recovered=len(recovered_unique),
        budgets={b:dict(v) for b,v in budgets.items()},scope='all cases' if all_cases else 'episode-intersecting cases',index_seconds=index_seconds,seconds=perf_counter()-t)

def development():
    assert (OUT/'phase6_overmerge_diagnosis.json').exists() and (OUT/'heldout_generation_manifest.json').exists()
    if (OUT/'policy_selection_record.md').exists(): raise ValueError('selection already frozen')
    results={}; perf=[]; context={}; sizes={p:[] for p in POLICIES}
    for policy in POLICIES:
        histories={}; ctx=[]
        for scenario,scale in WORKLOADS:
            hid=f'HISTORY_{scenario}_{scale}'; print(policy,hid,flush=True)
            graph,baseline,ledger,store_path=pickle.loads((WORK/(hid+'.pickle')).read_bytes())
            t=perf_counter(); g=bind(graph,policy); binding=perf_counter()-t
            t=perf_counter(); cases=build_cases(g); elapsed=perf_counter()-t
            assert cases==build_cases(g)
            histories[hid]=metrics(g,cases,ledger); sizes[policy].extend(len(c.member_event_ids) for c in cases)
            cc=context_metrics(g,cases,baseline,ledger,Store(store_path)); ctx.append(cc)
            perf.append(dict(policy=policy,history_id=hid,bind_seconds=binding,grouping_seconds=elapsed,context_seconds=cc['seconds']))
        agg=aggregate(list(histories.values())); agg['median_core_case_size']=statistics.median(sizes[policy]); agg['relevant_noncore_context_recall']=sum(c['relevant_noncore_available'] for c in ctx)/max(1,sum(c['relevant_noncore'] for c in ctx))
        results[policy]=dict(aggregate=agg,histories=histories); context[policy]=ctx
        write('development_policy_results.json',results); write('development_context_results.json',context); write('development_performance.json',perf)
    base=results['CURRENT_BASELINE']['aggregate']; eligible=[]
    for policy in POLICIES[1:]:
        q=results[policy]['aggregate']; failures=[]
        for yes,label in [(q['pairwise_precision']>=.02,'precision'),(q['pairwise_recall']>=.70,'recall'),(q['episode_completeness']>=.70,'completeness'),(q['over_merge_count']<=base['over_merge_count']/2,'overmerge'),(q['fragmented_episode_count']<=base['fragmented_episode_count']+12,'fragmentation'),(q['relevant_noncore_context_recall']>=.65,'context'),(q['maximum_core_case_size']<=base['maximum_core_case_size']/2,'maximum_case')]:
            if not yes: failures.append(label)
        q['selection_failed_gates']=failures
        q['flags']=['PRECISION_BY_FRAGMENTATION'] if q['pairwise_precision']>base['pairwise_precision'] and (q['episode_completeness']<.70 or q['fragmented_episode_count']>base['fragmented_episode_count']+12) else []
        if not failures: eligible.append(policy)
    base['flags']=['RECALL_BY_OVERMERGE']
    eligible.sort(key=lambda p:(results[p]['aggregate']['over_merge_count'],-results[p]['aggregate']['pairwise_f1'],-results[p]['aggregate']['episode_completeness'],results[p]['aggregate']['cases'],p))
    accepted=bool(eligible)
    probes=sorted([p for p in POLICIES[1:] if results[p]['aggregate']['pairwise_precision']>=.02 and results[p]['aggregate']['over_merge_count']<=base['over_merge_count']/2],key=lambda p:(-results[p]['aggregate']['pairwise_recall'],p))
    selected=eligible[0] if eligible else probes[0] if probes else None
    write('development_policy_results.json',results)
    record=dict(selected_policy=selected,development_accepted=accepted,eligible_policies=eligible,criterion=CRITERION,
        development_results_sha256=hashlib.sha256((OUT/'development_policy_results.json').read_bytes()).hexdigest(),heldout_manifest_sha256=hashlib.sha256((OUT/'heldout_generation_manifest.json').read_bytes()).hexdigest())
    write('selection.json',record)
    (OUT/'policy_selection_record.md').write_text('# Frozen selection\n\n'+CRITERION+'\n\n```json\n'+json.dumps(record,indent=2)+'\n```\n\nHeld-out metrics have not been computed. No further candidate changes are allowed.\n')
    print(record,flush=True)

def ingest_heldout(meta,labels):
    path=OUT/meta['records']; assert hashlib.sha256(path.read_bytes()).hexdigest()==meta['sha256']
    records=json.loads(path.read_bytes()); directory=WORK/meta['history_id']; directory.mkdir(exist_ok=True); store=Store(directory/'store'); indexes=defaultdict(list); events=[None]*len(records)
    for i,(source,row) in enumerate(records): indexes[source].append((i,row))
    for source,rows in indexes.items():
        p=directory/(source+'.jsonl'); p.write_bytes(b''.join(canonical(r)+b'\n' for i,r in rows))
        with patch('evidence_first_soc.ingest.now',return_value=NOW): raw_refs=ingest_file(p,source,'heldout-'+source,store)
        for (i,row),ref in zip(rows,raw_refs): events[i]=normalize(ref,store.read_raw(ref.raw_record_id)); labels[i]['event_id']=events[i].event_id
    forbidden=('episode_id','intended_episode_membership','benign_background','task_required','causal_relation','history_id')
    assert all(not any(k in canonical(e.model_dump(mode='json')).decode() for k in forbidden) for e in events)
    assert all(store.verify(e.raw_reference.raw_record_id) for e in events)
    return store,events,labels

def heldout():
    selection_record=json.loads((OUT/'selection.json').read_bytes()); selected=selection_record['selected_policy']; assert selected
    assert hashlib.sha256((OUT/'development_policy_results.json').read_bytes()).hexdigest()==selection_record['development_results_sha256']
    manifest=json.loads((OUT/'heldout_generation_manifest.json').read_bytes())
    assert hashlib.sha256((OUT/'heldout_generation_manifest.json').read_bytes()).hexdigest()==selection_record['heldout_manifest_sha256']
    assert hashlib.sha256((OUT/'heldout_ground_truth_ledger.json').read_bytes()).hexdigest()==manifest['ground_truth_sha256']
    truth=json.loads((OUT/'heldout_ground_truth_ledger.json').read_bytes())['labels']; histories={}; perf=[]; contexts=[]; bridges=[]; sizes=[]; mapped=[]
    for meta in manifest['histories']:
        hid=meta['history_id']; print('HELDOUT',hid,selected,flush=True)
        labels=[dict(r) for r in truth if r['history_id']==hid]; store,events,ledger=ingest_heldout(meta,labels); mapped.extend(ledger)
        t=perf_counter(); run=route(events,load_rules(),store,policy=ROUTING_POLICY); routing=perf_counter()-t
        t=perf_counter(); original=build(events,run.candidates,store=store); graph_seconds=perf_counter()-t
        t=perf_counter(); g=bind(original,selected); binding=perf_counter()-t
        t=perf_counter(); cases=build_cases(g); grouping=perf_counter()-t; assert cases==build_cases(g)
        histories[hid]=metrics(g,cases,ledger); sizes.extend(len(c.member_event_ids) for c in cases)
        (WORK/(hid+'.pickle')).write_bytes(pickle.dumps((g,cases,ledger,str(store.root),original)))
        # Historical grouping is used only to measure core->context movement, never candidate selection.
        baseline=build_cases(original)
        ctx=context_metrics(g,cases,baseline,ledger,store,all_cases=True); contexts.append(dict(history_id=hid,**ctx))
        perf.append(dict(history_id=hid,events=len(events),routing_seconds=routing,graph_seconds=graph_seconds,bind_seconds=binding,grouping_seconds=grouping,context_seconds=ctx['seconds']))
        bridges.extend(dict(history_id=hid,case_id=c.case_id,**analysis(g,c)) for c in cases if len(c.member_event_ids)>1)
        write('heldout_results.json',dict(policy=selected,histories=histories,aggregate=aggregate(list(histories.values())),scope='one frozen candidate; synthetic engineering evidence only'))
        write('heldout_case_bindings_'+hid+'.json',dict(policy=g.snapshot.grouping_policy_version,graph_version=g.snapshot.graph_builder_version,snapshot=g.snapshot.model_dump(mode='json'),ground_truth_ledger_version='synthetic-heldout-ledger/7.1.0',cases=[c.model_dump(mode='json') for c in cases]))
    result=json.loads((OUT/'heldout_results.json').read_bytes()); result['aggregate']['median_core_case_size']=statistics.median(sizes); write('heldout_results.json',result)
    write('heldout_event_truth_binding.json',dict(ledger_sha256=manifest['ground_truth_sha256'],labels=mapped))
    write('bridge_analysis.json',dict(heldout=bridges,definition='Bridge edge in accepted event graph; hard-removal flag also detects redundant weak cuts'))
    write('context_preservation_results.json',dict(heldout=contexts,development=json.loads((OUT/'development_context_results.json').read_bytes())))
    write('performance_results.json',dict(phase6_rerun=json.loads((OUT/'baseline_performance.json').read_bytes()),development=json.loads((OUT/'development_performance.json').read_bytes()),heldout=perf,peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,routing_profile=json.loads((OUT/'routing_profile.json').read_bytes()),limitations='Single-process warm-cache measurements; development graph/routing cached and measured separately. Profiled medium routing includes instrumentation overhead. Full investigation measured separately. No routing rewrite.'))

def main():
    p=argparse.ArgumentParser(); p.add_argument('stage',choices=['development','heldout']); a=p.parse_args()
    with patch.object(socket.socket,'connect',side_effect=AssertionError('provider/network forbidden')) as n,patch.object(socket.socket,'connect_ex',side_effect=AssertionError('provider/network forbidden')) as n2:
        (development if a.stage=='development' else heldout)()
        assert n.call_count==n2.call_count==0
if __name__=='__main__': main()
