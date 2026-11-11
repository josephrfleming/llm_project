"""Independent, overlapping predicate rejection census of the frozen all-pairs path."""
from collections import Counter
from itertools import combinations
from time import perf_counter
from evidence_first_soc.routing.bindings import read_field

def census(events,window):
    counts=Counter(); capable=Counter(); rejected=Counter(); times=Counter()
    start=perf_counter()
    facts={e.event_id:{f:read_field(e,f) for f in ('ProcessGuid','ParentProcessGuid','DestinationIp','Image')} for e in events}
    entities={e.event_id:{(x.kind,x.key) for x in e.entities} for e in events}
    times['field_extraction']=perf_counter()-start
    it=combinations(events,2)
    while True:
        t=perf_counter()
        try: a,b=next(it)
        except StopIteration: break
        times['pair_enumeration']+=perf_counter()-t; counts['candidate_pairs']+=1
        t=perf_counter(); clock=a.sensor==b.sensor and a.timestamp is not None and b.timestamp is not None
        near=clock and abs((a.timestamp-b.timestamp).total_seconds())<=window
        times['temporal_comparison']+=perf_counter()-t
        t=perf_counter(); shared=entities[a.event_id]&entities[b.event_id]; kinds={k for k,_ in shared}
        times['entity_comparison']+=perf_counter()-t
        if not near: rejected['time_window_or_unresolved_clock']+=1
        if 'host' not in kinds: rejected['host_mismatch']+=1
        if not kinds: rejected['entity_mismatch']+=1
        types={a.event_type,b.event_type}
        if types not in ({'process_creation'}, {'process_creation','network_connection'}, {'authentication','process_creation'}, {'alert','network_connection'}): rejected['event_type_incompatibility']+=1
        if any(state!='PRESENT' for e in (a,b) for state,value in facts[e.event_id].values()): rejected['missing_or_malformed_any_join_field']+=1
        for k in ('host','process','user'):
            if k in kinds: capable['same_'+k]+=1
        if near: capable['temporal_nearby']+=1
        if 'process' in kinds and types=={'process_creation','network_connection'}: capable['process_network_connection']+=1
        if 'host' in kinds and types=={'process_creation'}:
            for p,c in ((a,b),(b,a)):
                pf,cf=p.facts.get('process_guid'),c.facts.get('parent_process_guid')
                if pf and cf and pf.value==cf.value: capable['parent_process']+=1
        if near and types=={'authentication','process_creation'} and {'host','user'}<=kinds:
            auth,proc=(a,b) if a.event_type=='authentication' else (b,a)
            if auth.timestamp<=proc.timestamp: capable['authentication_then_process']+=1
        if near and types=={'alert','network_connection'}:
            x,y=facts[a.event_id]['DestinationIp'],facts[b.event_id]['DestinationIp']
            if x[0]==y[0]=='PRESENT' and x==y: capable['alert_matching_destination']+=1
    return dict(events=len(events),**counts,capable=dict(capable),rejections_overlapping=dict(rejected),instrumented_seconds=dict(times),
        second_native_pair_scan=len(events)*(len(events)-1)//2,repeated_executable_upper_bound_visits=len(events)**2,
        definitions='Overlapping rejection predicates, not an additive waterfall. Missing/malformed fields counted even for incompatible families. Per-family capable counts are exact legacy correlation matches; parent count is directed. CPU instrumentation overhead excluded from benchmarks.')
