"""Offline indexed-router diagnostics. Telemetry is data, never executable text."""
import json
from pathlib import Path
from time import perf_counter,process_time
import resource
from .artifacts import read_events
from .engine import route as legacy,canonical,ENGINE_HASH
from .indexed_engine import route as optimized
from .indexed import TemporalIndex,code_hash,native_temporal
from .models import RoutingPolicy
from .sigma import load_rules,evaluate_batch
from .bindings import read_field,BINDINGS
from evidence_first_soc.correlation import correlate
from evidence_first_soc.ingest.adapters import normalize


def semantic(run):
    value=run.model_dump(mode='json');value.pop('implementation_version');return value


def explain_pair(events,left,right,policy):
    index=TemporalIndex(events,policy.window_seconds)
    if left==right or left not in index._events or right not in index._events: raise ValueError('two distinct snapshot events required')
    a,b=index._events[left],index._events[right]
    found=index.query_candidate_neighbors(left).get(right,())
    fields={e.event_id:{f:read_field(e,f) for f in BINDINGS} for e in (a,b)}
    relations=[e.model_dump(mode='json') for e in correlate([a,b],policy.window_seconds)]
    signals=[s.model_dump(mode='json') for s in native_temporal(events,policy) if {left,right}<=set(s.source_event_ids)]
    return dict(events=[left,right],discovery_families=found,fields=fields,predicates=dict(same_sensor=a.sensor==b.sensor,
        timestamps_available=a.timestamp is not None and b.timestamp is not None,delta_seconds=(b.timestamp-a.timestamp).total_seconds() if a.timestamp and b.timestamp else None,
        shared_entity_keys=sorted({(e.kind,e.key) for e in a.entities}&{(e.kind,e.key) for e in b.entities}),event_types=[a.event_type,b.event_type]),
        rule_evaluations={eid:[ev.model_dump(mode='json') for ev in evs] for eid,evs in evaluate_batch(load_rules(),[a,b]).items()},
        legacy_correlation_relations=relations,native_signals_containing_both=signals,
        interpretation='Index discovery is not evidence. PRESENT/MISSING/MALFORMED are mapped field states. Absent native signals are not a rule NO_MATCH: the unchanged rule evaluator independently retains indeterminate states. Cross-sensor native ordering is unavailable. Repeated-executable signals depend on the complete snapshot.',index_provenance=index.provenance)


def add_commands(commands):
    root=commands.add_parser('routing');subs=root.add_subparsers(dest='routing_command',required=True)
    for name in ('profile','compare','run'):
        sub=subs.add_parser(name);sub.add_argument('history',type=Path)
        sub.add_argument('--window-seconds',type=int,default=60)
        if name=='compare':
            sub.add_argument('--legacy',action='store_true');sub.add_argument('--optimized',action='store_true')
        else: sub.add_argument('--implementation',choices=['LEGACY_PHASE7_ROUTER','INDEXED_V1'],default='INDEXED_V1')
        if name=='run': sub.add_argument('--output',type=Path,required=True)
    sub=subs.add_parser('indexes');sub.add_argument('action',choices=['stats']);sub.add_argument('history',type=Path);sub.add_argument('--window-seconds',type=int,default=60)
    sub=subs.add_parser('explain-pair');sub.add_argument('history',type=Path);sub.add_argument('event1');sub.add_argument('event2');sub.add_argument('--window-seconds',type=int,default=60)
    sub=subs.add_parser('replay');sub.add_argument('manifest',type=Path)


def dispatch(args,store):
    if args.routing_command=='replay':
        expected=json.loads(args.manifest.read_bytes())
        implementations={'INDEXED_V1':(optimized,code_hash()),'LEGACY_PHASE7_ROUTER':(legacy,ENGINE_HASH)}
        if expected['ROUTING_IMPLEMENTATION'] not in implementations: raise ValueError('unsupported routing implementation')
        router,expected_hash=implementations[expected['ROUTING_IMPLEMENTATION']]
        if expected['build_code_sha256']!=expected_hash: raise ValueError('stale routing execution record')
        from .models import RoutingRun
        reference=RoutingRun.model_validate(expected['result'])
        actual=router(reference.events,load_rules(),store,reference.policy,reference.history)
        if actual!=reference: raise ValueError('indexed routing replay mismatch')
        print(json.dumps(dict(replay_identical=True,PROVIDER_CALLS=0)));return 0
    events=read_events(args.history); policy=RoutingPolicy(max_events=10000,window_seconds=args.window_seconds)
    for e in events:
        ref=store.reference(e.raw_reference.raw_record_id)
        if ref!=e.raw_reference or normalize(ref,store.read_raw(ref.raw_record_id))!=e: raise ValueError('event differs from raw replay')
    if args.routing_command=='indexes':
        index=TemporalIndex(events,policy.window_seconds);index.candidate_pairs();result=index.report()
    elif args.routing_command=='explain-pair': result=explain_pair(events,args.event1,args.event2,policy)
    else:
        def measure(router):
            stats={};t=perf_counter();cpu=process_time()
            run=router(events,load_rules(),store,policy,**({'diagnostics':stats} if router is optimized else {}))
            return run,dict(wall_seconds=perf_counter()-t,cpu_seconds=process_time()-cpu,process_peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,diagnostics=stats)
        if args.routing_command=='compare':
            a,ta=measure(legacy);b,tb=measure(optimized)
            result=dict(SEMANTIC_MISMATCH_COUNT=int(semantic(a)!=semantic(b)),legacy=ta,optimized=tb)
        else:
            router=optimized if args.implementation=='INDEXED_V1' else legacy
            run,timing=measure(router);result=dict(ROUTING_IMPLEMENTATION=args.implementation,ROUTING_POLICY='same Phase-7 routing semantics',build_code_sha256=code_hash() if router is optimized else ENGINE_HASH,timing=timing,PROVIDER_CALLS=0)
            if args.routing_command=='run':
                result['result']=run.model_dump(mode='json');args.output.parent.mkdir(parents=True,exist_ok=True)
                store.immutable_write(args.output,canonical(result));result=dict(output=str(args.output),ROUTING_IMPLEMENTATION=args.implementation)
    print(json.dumps(result,sort_keys=True,indent=2));return int(result.get('SEMANTIC_MISMATCH_COUNT',0)>0)
