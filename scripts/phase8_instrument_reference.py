"""Observational instrumentation of unchanged correlate source, differential checked.

This validation-only worker compiles the exact historical predicate source with
clock reads around blocks. It is never imported by production routing.
"""
import inspect,pickle,socket,json
from collections import Counter
from itertools import combinations
from time import perf_counter
from unittest.mock import patch
from pathlib import Path
import evidence_first_soc.correlation as correlation
from evidence_first_soc.routing import engine
from evidence_first_soc.routing.sigma import load_rules
from evidence_first_soc.storage import Store
from phase8_baseline import OUT,sha,write,projection
from validate_phase6 import ROUTING_POLICY


def instrument(events,window):
    times=Counter();counts=Counter();families={name:Counter() for name in ('parent_process','process_network_connection','authentication_then_process','alert_matching_destination')}
    fields={e.event_id:{f:engine.read_field(e,f) for f in ('ProcessGuid','ParentProcessGuid','DestinationIp')} for e in events}
    entities={e.event_id:{(x.kind,x.key) for x in e.entities} for e in events}
    def family_census(a,b):
        types={a.event_type,b.event_type}; ordered=[]
        if types=={'process_creation'}: ordered=[('parent_process',a,b),('parent_process',b,a)]
        elif types=={'process_creation','network_connection'}: ordered=[('process_network_connection',a,b) if a.event_type=='process_creation' else ('process_network_connection',b,a)]
        elif types=={'authentication','process_creation'}: ordered=[('authentication_then_process',a,b) if a.event_type=='authentication' else ('authentication_then_process',b,a)]
        elif types=={'alert','network_connection'}: ordered=[('alert_matching_destination',a,b)]
        for family,left,right in ordered:
            row=families[family];row['type_compatible_attempts']+=1;shared={k for k,key in entities[left.event_id]&entities[right.event_id]}
            clock=left.sensor==right.sensor and left.timestamp is not None and right.timestamp is not None
            if not clock: row['unresolved_clock_or_sensor_mismatch']+=1
            if clock:
                delta=(right.timestamp-left.timestamp).total_seconds()
                if not (-window<=delta<=window if family=='alert_matching_destination' else 0<=delta<=window): row['time_window_or_reverse_order']+=1
            if family in ('parent_process','authentication_then_process') and 'host' not in shared: row['host_mismatch']+=1
            if family=='process_network_connection' and 'process' not in shared or family=='authentication_then_process' and 'user' not in shared: row['entity_mismatch']+=1
            required=[]
            if family=='parent_process': required=[fields[left.event_id]['ProcessGuid'],fields[right.event_id]['ParentProcessGuid']]
            if family=='process_network_connection': required=[fields[left.event_id]['ProcessGuid'],fields[right.event_id]['ProcessGuid']]
            if family=='alert_matching_destination': required=[fields[left.event_id]['DestinationIp'],fields[right.event_id]['DestinationIp']]
            if any(state=='MISSING' for state,value in required): row['missing_required_fields']+=1
            if any(state=='MALFORMED' for state,value in required): row['malformed_required_fields']+=1
            if family in ('parent_process','alert_matching_destination') and all(state=='PRESENT' for state,value in required) and required[0][1]!=required[1][1]: row['entity_value_mismatch']+=1
    def pairs(events,size):
        iterator=combinations(events,size)
        while True:
            t=perf_counter()
            try: pair=next(iterator)
            except StopIteration: return
            times['pair_enumeration']+=perf_counter()-t;counts['pair_visits']+=1
            family_census(*pair)
            yield pair
    source=inspect.getsource(correlation.correlate)
    source=source.replace('        left =', '        phase8_t = tick()\n        left =',1)
    source=source.replace('        shared = left & {(x.kind, x.key) for x in b.entities}', '        right = {(x.kind, x.key) for x in b.entities}\n        timings["field_extraction"] += tick()-phase8_t\n        phase8_t = tick()\n        shared = left & right')
    source=source.replace('        if a.sensor == b.sensor', '        timings["entity_comparison_and_family_selection"] += tick()-phase8_t\n        phase8_t = tick()\n        if a.sensor == b.sensor',1)
    source=source.replace('        for source, target, relation in relationships:', '        timings["temporal_comparison"] += tick()-phase8_t\n        phase8_t = tick()\n        for source, target, relation in relationships:\n            counts[relation] += 1',1)
    source=source.replace('    return edges','        timings["relation_construction"] += tick()-phase8_t\n    return edges')
    namespace=dict(vars(correlation),combinations=pairs,tick=perf_counter,timings=times,counts=counts)
    exec(compile(source,'<instrumented-frozen-correlate>','exec'),namespace)
    return namespace['correlate'],times,counts,families


def main():
    baseline=json.loads((OUT/'baseline_hashes.json').read_bytes()); profiles=json.loads((OUT/'legacy_profile.json').read_bytes())
    for row in profiles:
        hid=row['history'];v=pickle.loads(Path('build/phase7',hid+'.pickle').read_bytes());events=v[0].events
        fn,times,counts,families=instrument(events,ROUTING_POLICY.window_seconds); original_field=engine.read_field;original_signal=engine.make_signal
        def field(*a,**kw):
            t=perf_counter();result=original_field(*a,**kw);times['routing_mapped_field_extraction']+=perf_counter()-t;return result
        def signal(*a,**kw):
            t=perf_counter();result=original_signal(*a,**kw);times['routing_signal_construction']+=perf_counter()-t;return result
        with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')),patch.object(engine,'correlate',fn),patch.object(engine,'read_field',field),patch.object(engine,'make_signal',signal):
            t=perf_counter();run=engine.route(events,load_rules(),Store(v[3]),ROUTING_POLICY);wall=perf_counter()-t
        expected=next(r for r in baseline['histories'] if r['history']==hid)['sections']['routing']['semantic_sha256']
        assert sha(engine.canonical(projection(run)))==expected
        row['instrumented_legacy_correlate_timings']=dict(times)
        for family in ('same_host','same_process','same_user','parent_process','process_network_connection','temporal_nearby'): counts.setdefault(family,0)
        row['instrumented_correlate_counts']=dict(counts)
        signals={s.signal_id:s for c in run.candidates for s in c.temporal_relationships}
        row['native_signals_by_family']=dict(Counter(s.value for s in signals.values()))
        total=len(events)*(len(events)-1)//2
        row['routing_family_rejections_overlapping']={name:dict(c,event_type_incompatibility=(2*total if name=='parent_process' else total)-c['type_compatible_attempts']) for name,c in families.items()}
        row['family_rejection_definition']='Independent overlapping reasons among type-compatible attempts. Parent attempts are directed, others have one orientation. Authentication requires entity keys, not additional mapped fields. Window failures distinguish available same-sensor clocks from unavailable/cross-sensor ordering.'
        row['instrumented_route_wall_seconds']=wall
        row['instrumentation_semantic_match']=True
        row['actual_repeated_executable_scan_visits']=sum(bool(next((x.key for x in e.entities if x.kind=='host'),None)) and original_field(e,'Image')[0]=='PRESENT' and e.timestamp is not None for e in events)*len(events)
        row['timing_definition']='Block timings are exclusive within correlate: pair retrieval, entity extraction, entity/family predicates, temporal predicate, Edge construction. Native mapped-field and signal-construction timers are separate and may be nested. Candidate assembly self time is from the independent cProfile. Instrumented wall clocks are not speedup samples.'
        write('legacy_profile.json',profiles);print(hid,wall,flush=True)
if __name__=='__main__':main()
