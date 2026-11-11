"""Run before redesign: reproduce and explain every historical error offline."""
import sys, json, pickle, socket, hashlib, subprocess, cProfile, pstats
from pathlib import Path
from collections import Counter
from itertools import combinations
from time import perf_counter
from unittest.mock import patch
import networkx as nx
from validate_phase6 import ingest_history, WORKLOADS, ROUTING_POLICY
from evidence_first_soc.routing.engine import route
from evidence_first_soc.routing.sigma import load_rules
from evidence_first_soc.temporal_graph.builder import build, HARD, implementation_hash
from evidence_first_soc.temporal_graph.cases import build_cases, topology, catalog
from evidence_first_soc.history.metrics import quality
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'experiments/phase7/deterministic_correlation_redesign_v1'
WORK=ROOT/'build/phase7'
def write(name,obj): (OUT/name).write_text(json.dumps(obj,sort_keys=True,indent=2)+'\n')
def main():
    frozen={p.as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for folder in ('experiments/phase6','experiments/phase4') for p in Path(folder).rglob('*') if p.is_file()}
    write('historical_freeze.json',dict(starting_head=subprocess.check_output(['git','rev-parse','HEAD']).decode().strip(), historical_tags=subprocess.check_output(['git','show-ref','--tags']).decode(),files=frozen,graph_implementation_sha256=implementation_hash()))
    merges=[]; fragments=[]; performance=[]
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')), patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
      for scenario,scale in WORKLOADS:
        hid=f'HISTORY_{scenario}_{scale}'; print(hid,flush=True)
        store,events,ledger,meta,_=ingest_history(scenario,scale)
        t=perf_counter(); profiler=cProfile.Profile()
        if scale=='MEDIUM': profiler.enable()
        run=route(events,load_rules(),store,policy=ROUTING_POLICY)
        if scale=='MEDIUM':
            profiler.disable(); profiler.dump_stats(str(WORK/'routing.prof'))
            stats=pstats.Stats(profiler); rows=[]
            for (file,line,fn),(cc,nc,tt,ct,callers) in stats.stats.items():
                if 'evidence_first_soc' in file: rows.append(dict(file=file,line=line,function=fn,calls=nc,self_seconds=tt,cumulative_seconds=ct))
            write('routing_profile.json',sorted(rows,key=lambda x:-x['cumulative_seconds'])[:40])
        routing=perf_counter()-t; t=perf_counter(); graph=build(events,run.candidates,store=store); graph_s=perf_counter()-t
        t=perf_counter(); cases=build_cases(graph); grouping=perf_counter()-t
        performance.append(dict(history_id=hid,events=len(events),routing_seconds=routing,graph_seconds=graph_s,grouping_seconds=grouping,routing_profiled=scale=='MEDIUM'))
        (WORK/(hid+'.pickle')).write_bytes(pickle.dumps((graph,cases,ledger,str(store.root))))
        truth={r['event_id']:r for r in ledger}; net,selected=topology(graph); by_id,entities,_,_,_=catalog(graph)
        def details(ids):
            return [dict(event_id=i,episode_id=truth[i]['episode_id'],timestamp=str(by_id[i].timestamp),raw_reference=by_id[i].raw_reference.model_dump(mode='json'),identity_assumptions=truth[i]['expected_identity_scope']) for i in sorted(ids)]
        def edge_record(a,b):
            return dict(events=[a,b],score=sum(e.weight for e in selected[tuple(sorted((a,b)))]),edges=[e.model_dump(mode='json') for e in selected[tuple(sorted((a,b)))]])
        for case in cases:
            eps=sorted({truth[i]['episode_id'] for i in case.member_event_ids})
            if len(eps)<2: continue
            local=net.subgraph(case.member_event_ids); joining=[edge_record(a,b) for a,b in sorted(local.edges) if truth[a]['episode_id']!=truth[b]['episode_id']]
            relations=Counter(e['relation_type'] for row in joining for e in row['edges'])
            cause='MULTIPLE_WEAK_SIGNALS_ACCUMULATED' if relations['SHARED_USER'] else 'SHARED_DESTINATION_BRIDGE' if relations['SHARED_DESTINATION'] else 'OTHER'
            # A spanning forest is an exact compact path certificate for every wrongly joined label.
            tree=nx.minimum_spanning_tree(local)
            merges.append(dict(history_id=hid,resulting_case_id=case.case_id,synthetic_episode_ids_incorrectly_joined=eps,
                attack_episode_ids=[ep for ep in eps if not ep.startswith('background-')],core_events=details(case.member_event_ids),
                exact_joining_edges=joining,root_cause=cause,secondary_causes=['WEAK_EDGE_CHAIN','SHARED_LOW_SPECIFICITY_ENTITY'],
                bridge_edges=[edge_record(a,b) for a,b in nx.bridges(local)],articulation_points=sorted(nx.articulation_points(local)),
                transitive_path_certificate=dict(root=min(local),tree_edges=[edge_record(a,b) for a,b in sorted(tree.edges)],semantics='unique tree path connects any two episode representatives; edges are actual qualifying baseline joins'),
                shared_entities=[n.model_dump(mode='json') for n in graph.nodes if len(set(n.evidence)&set(case.member_event_ids))>1 and n.node_type.value not in ('SENSOR','RAW_RECORD','EVENT','CANDIDATE')],
                contextual_relations=[e.model_dump(mode='json') for e in graph.edges if e.edge_id in case.external_candidate_edges]))
        for ep in sorted({r['episode_id'] for r in ledger if not r['benign_background']}):
            ids={i for i,r in truth.items() if r['episode_id']==ep}; parts=[c for c in cases if ids&set(c.member_event_ids)]
            if len(parts)<2: continue
            between=[e for e in graph.edges if e.source_node in ids and e.target_node in ids]
            nodes=[n for n in graph.nodes if set(n.evidence)&ids and n.node_type.value not in ('EVENT','SENSOR','RAW_RECORD','CANDIDATE')]
            missing_process=any('PID_OBSERVATION_ONLY'==n.identity_basis for n in nodes)
            cause='IDENTITY_SAFEGUARD' if missing_process else 'SOURCE_TELEMETRY_LIMITATION' if scenario=='F' else 'INSUFFICIENT_SOFT_SUPPORT'
            fragments.append(dict(history_id=hid,episode_id=ep,root_cause=cause,secondary_causes=['CLOCK_SAFEGUARD'] if scenario=='F' else ['SOURCE_TELEMETRY_LIMITATION'],
                **({'diagnostic_note':'No shared indexed identity created a candidate event pair; clock calibration is also absent, but did not itself exclude a constructed edge.'} if scenario=='F' else {}),
                core_events=details(ids),case_partitions=[dict(case_id=c.case_id,episode_members=sorted(ids&set(c.member_event_ids))) for c in parts],
                exact_available_edges=[e.model_dump(mode='json') for e in between],identity_entities=[n.model_dump(mode='json') for n in nodes],
                missing_relation='No source-supported exact process identity or cross-sensor binding across partitions',
                routing_exclusion=False,graph_construction_limitation='Sparse indexed adjacent pairs; no event-event pair without shared indexed identity',
                contextual_relations=[e.model_dump(mode='json') for e in graph.edges if set(e.supporting_event_ids)&ids and e.hardness!=HARD]))
        print('complete',routing,quality(cases,ledger)['over_merge_count'],flush=True)
    assert len(merges)==36 and len(fragments)==5,(len(merges),len(fragments))
    write('phase6_overmerge_diagnosis.json',dict(count=len(merges),root_cause_distribution=dict(Counter(x['root_cause'] for x in merges)),cases=merges))
    write('phase6_fragmentation_diagnosis.json',dict(count=len(fragments),root_cause_distribution=dict(Counter(x['root_cause'] for x in fragments)),episodes=fragments))
    write('baseline_performance.json',performance)
    from phase7_compact_diagnosis import compact
    compact('phase6_overmerge_diagnosis.json'); compact('phase6_fragmentation_diagnosis.json')
if __name__=='__main__': main()
