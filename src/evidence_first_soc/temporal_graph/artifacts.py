"""Immutable graph/journal bundles; a replaceable pointer selects the working view."""
from pathlib import Path
import json
import re
from .models import Graph, Journal, Node, Edge, TimeEvidence
from .builder import build, canonical, refs, VERSION, HARD
from .cases import create, replay, explain, recompute, merge, split
from .hypotheses import add_initial
from evidence_first_soc.provenance import stable_id, digest


def export_view(graph,journal):
    active,hs=replay(journal)
    nodes=list(graph.nodes); edges=list(graph.edges); by_id={e.event_id:e for e in graph.events}; times=dict(graph.times)
    def derived_node(identifier,kind,label,support,provenance,status):
        nodes.append(Node(node_id=identifier,node_type=kind,label=label,identity_basis='VERSIONED_DERIVED_VIEW',
            strength='EXACT',evidence=tuple(support),derivation=VERSION,provenance=provenance,epistemic_status=status))
    def derived_edge(a,b,kind,support,status='DERIVED_DETERMINISTIC'):
        edges.append(Edge(edge_id=stable_id('viewedge',a,b,kind,digest(canonical(journal))),relation_type=kind,source_node=a,target_node=b,
            supporting_event_ids=tuple(support),derivation='case-view',derivation_version=VERSION,epistemic_status=status,
            hardness=HARD if status!='HYPOTHESIS' else 'SOFT_HEURISTIC_RELATION',strength='EXACT' if status!='HYPOTHESIS' else 'UNRESOLVED',
            temporal_scope=tuple(times[i] for i in support),provenance=refs([by_id[i] for i in support]),weight=0))
    for c in sorted(active.values(),key=lambda c:c.case_id):
        derived_node(c.case_id,'CASE',c.case_id,c.member_event_ids,c.provenance,'DERIVED_DETERMINISTIC')
        for eid in c.member_event_ids: derived_edge(c.case_id,eid,'CASE_CONTAINS',[eid])
    for h in sorted(hs.values(),key=lambda h:h.hypothesis_id):
        if h.case_id not in active or h.created_from_snapshot!=graph.snapshot or h.case_revision!=active[h.case_id].case_revision: continue
        derived_node(h.hypothesis_id,'HYPOTHESIS',h.statement,active[h.case_id].member_event_ids,h.provenance,'HYPOTHESIS')
        for link in h.supported_by: derived_edge(h.hypothesis_id,link.evidence_id,'HYPOTHESIS_SUPPORTED_BY',[link.evidence_id],'HYPOTHESIS')
        for link in h.contradicted_by: derived_edge(h.hypothesis_id,link.evidence_id,'HYPOTHESIS_CONTRADICTED_BY',[link.evidence_id],'HYPOTHESIS')
    return {'snapshot':graph.snapshot.model_dump(mode='json'),'nodes':[n.model_dump(mode='json') for n in sorted(nodes,key=lambda n:n.node_id)],
        'edges':[e.model_dump(mode='json') for e in sorted(edges,key=lambda e:e.edge_id)],
        'cases':[c.model_dump(mode='json') for c in sorted(active.values(),key=lambda c:c.case_id)],
        'hypotheses':[h.model_dump(mode='json') for h in sorted(hs.values(),key=lambda h:h.hypothesis_id)]}

def publish(store,graph,journal,routing_manifest=None):
    root=store.root/'graphs'/graph.snapshot.snapshot_id
    root.mkdir(parents=True,exist_ok=True)
    store.immutable_write(root/'graph.json',canonical(graph))
    if routing_manifest is not None:
        store.immutable_write(root/'routing.json',canonical({'manifest':str(Path(routing_manifest).resolve())}))
    jid=stable_id('journal',canonical(journal).decode())
    store.immutable_write(root/(jid+'.json'),canonical(journal))
    store.immutable_write(root/(jid+'.view.json'),canonical(export_view(graph,journal)))
    pointer=store.root/'graphs'/'current.json'
    temporary=pointer.with_suffix('.tmp')
    temporary.write_bytes(canonical({'snapshot_id':graph.snapshot.snapshot_id,'journal_id':jid}))
    temporary.replace(pointer)
    return root

def load(store):
    pointer=json.loads((store.root/'graphs'/'current.json').read_bytes())
    for key,prefix in [('snapshot_id','snapshot'),('journal_id','journal')]:
        if not re.fullmatch(prefix+r'_[0-9a-f]{64}',pointer[key]): raise ValueError('invalid graph pointer')
    root=store.root/'graphs'/pointer['snapshot_id']
    graph=Graph.model_validate_json((root/'graph.json').read_bytes())
    if graph.snapshot.snapshot_id!=pointer['snapshot_id']: raise ValueError('snapshot pointer mismatch')
    journal=Journal.model_validate_json((root/(pointer['journal_id']+'.json')).read_bytes())
    if stable_id('journal',canonical(journal).decode())!=pointer['journal_id']: raise ValueError('journal content mismatch')
    replay(journal)
    # Inspection remains possible after code changes; explicit verify rebuilds under this implementation.
    return graph,journal

def verify(store,graph,journal):
    root=store.root/'graphs'/graph.snapshot.snapshot_id
    if graph.candidates:
        from evidence_first_soc.routing.artifacts import replay as replay_routing
        manifest=json.loads((root/'routing.json').read_bytes())['manifest']
        run=replay_routing(manifest,store)
        if tuple(sorted(run.candidates,key=lambda c:c.candidate_id))!=graph.candidates: raise ValueError('Phase-2 candidates changed')
    rebuilt=build(graph.events,graph.candidates,store=store,time_evidence=dict(graph.times))
    if graph.snapshot.grouping_policy_version.startswith('correlation/7.'):
        from evidence_first_soc.correlation.policies import bind, policy_name
        rebuilt=bind(rebuilt,policy_name(graph))
    if rebuilt!=graph:
        # Frozen Phase-3–6 graph semantics remain executable after Phase-7 edits.
        from evidence_first_soc.correlation.historical_v3.builder import build as historical_build
        from evidence_first_soc.correlation.historical_v3.models import TimeEvidence as HistoricalTime
        historical=historical_build(graph.events,graph.candidates,store=store,time_evidence={i:HistoricalTime.model_validate(t.model_dump()) for i,t in graph.times})
        if graph.snapshot.grouping_policy_version.startswith('correlation/7.'):
            from .models import Graph
            historical=bind(Graph.model_validate(historical.model_dump()),policy_name(graph))
        if historical.model_dump(mode='json')!=graph.model_dump(mode='json'):
            raise ValueError('graph replay mismatch; implementation or evidence changed')
    active,hs=replay(journal)
    from .cases import make_case
    from .hypotheses import validate_links, assess
    for change in journal.events:
        for c in change.cases:
            if c.created_from_snapshot!=graph.snapshot: raise ValueError('case snapshot mismatch')
            if make_case(graph,c.member_event_ids,c.excluded_edge_ids,c.case_id,c.case_revision,override=c.grouping_override_reason)!=c: raise ValueError('case replay mismatch')
        for h in change.hypotheses:
            case=next((c for prior in reversed(journal.events[:change.sequence]) for c in prior.cases if c.case_id==h.case_id),None)
            if case is None: raise ValueError('hypothesis has no case')
            validate_links(graph,case,h.supported_by+h.contradicted_by,h.origin)
            if h.missing_expected_evidence!=assess(h.hypothesis_type,h.supported_by) or h.provenance!=case.provenance: raise ValueError('hypothesis provenance or sufficiency mismatch')
    return {'raw_evidence_verified':len(graph.events),'graph_replay':True,'journal_replay':True,
        'case_provenance_complete':True,'hypothesis_observation_separation':True}

def add_commands(commands):
    graph=commands.add_parser('graph').add_subparsers(dest='graph_command',required=True)
    p=graph.add_parser('build'); p.add_argument('path',type=Path); p.add_argument('--routing-manifest',type=Path); p.add_argument('--time-evidence',type=Path); p.add_argument('--correlation-policy', choices=['CURRENT_BASELINE','HARD_BACKBONE','ANCHOR_GATED_SOFT_PROMOTION','MULTI_SIGNAL_PROMOTION','BRIDGE_VETO'], default='ANCHOR_GATED_SOFT_PROMOTION')
    for name in ('stats','verify','export'): graph.add_parser(name)
    graph.add_parser('entity').add_argument('entity_id')
    case=commands.add_parser('case').add_subparsers(dest='case_command',required=True)
    case.add_parser('list')
    for name in ('show','explain','recompute'):
        p=case.add_parser(name); p.add_argument('case_id')
        if name=='recompute': p.add_argument('--exclude-edge',action='append',default=None)
    p=case.add_parser('merge'); p.add_argument('case_ids',nargs='+'); p.add_argument('--reason',required=True)
    p=case.add_parser('split'); p.add_argument('case_id'); p.add_argument('--partitions',required=True,help='JSON array of event-ID arrays'); p.add_argument('--reason',required=True)
    hypothesis=commands.add_parser('hypothesis').add_subparsers(dest='hypothesis_command',required=True)
    hypothesis.add_parser('list').add_argument('case_id'); hypothesis.add_parser('show').add_argument('hypothesis_id')

def dispatch(args,store):
    if args.command=='graph' and args.graph_command=='build':
        from evidence_first_soc.routing.artifacts import read_events, replay as replay_routing, save_run
        from evidence_first_soc.routing.engine import route
        from evidence_first_soc.routing.sigma import load_rules, DEFAULT_RULES
        events=read_events(args.path)
        if args.routing_manifest:
            run=replay_routing(args.routing_manifest,store)
            if sorted(events,key=lambda e:e.event_id)!=run.events: raise ValueError('normalized input differs from routing run')
            manifest=args.routing_manifest
        else:
            run=route(events,load_rules(),store)
            manifest=save_run(run,DEFAULT_RULES,store)
        metadata={k:TimeEvidence.model_validate(v) for k,v in json.loads(args.time_evidence.read_bytes()).items()} if args.time_evidence else None
        graph=build(run.events+run.history,run.candidates,store=store,time_evidence=metadata)
        from evidence_first_soc.correlation.policies import bind
        graph=bind(graph,args.correlation_policy)
        journal=add_initial(graph,create(graph))
        root=publish(store,graph,journal,manifest)
        result={'snapshot_id':graph.snapshot.snapshot_id,'path':str(root),'metrics':graph.metrics}
    else:
        graph,journal=load(store); active,hs=replay(journal)
        if args.command=='graph':
            if args.graph_command=='stats': result=graph.metrics
            elif args.graph_command=='verify': result=verify(store,graph,journal)
            elif args.graph_command=='export': result=export_view(graph,journal)
            else:
                node=next((n for n in export_view(graph,journal)['nodes'] if n['node_id']==args.entity_id),None)
                if node is None: raise ValueError('entity not found')
                result={'node':node,'edges':[e.model_dump(mode='json') for e in graph.edges if args.entity_id in (e.source_node,e.target_node)]}
        elif args.command=='case':
            if args.case_command=='list': result=[c.model_dump(mode='json') for c in active.values()]
            elif args.case_command=='merge':
                verify(store,graph,journal)
                journal=merge(graph,journal,args.case_ids,args.reason); publish(store,graph,journal); result={'journal_events':len(journal.events)}
            else:
                if args.case_id not in active: raise ValueError('case not found in current view')
                case=active[args.case_id]
                if args.case_command=='show': result=case.model_dump(mode='json')
                elif args.case_command=='explain': result=explain(graph,case)
                else:
                    verify(store,graph,journal)
                    journal=split(graph,journal,args.case_id,json.loads(args.partitions),args.reason) if args.case_command=='split' else recompute(graph,journal,args.case_id,args.exclude_edge)
                    journal=add_initial(graph,journal)
                    publish(store,graph,journal); result={'journal_events':len(journal.events)}
        else:
            if args.hypothesis_command=='list':
                if args.case_id not in active: raise ValueError('case not found')
                result=[h.model_dump(mode='json') for h in hs.values() if h.case_id==args.case_id and h.case_revision==active[args.case_id].case_revision]
            else:
                if args.hypothesis_id not in hs: raise ValueError('hypothesis not found')
                result=hs[args.hypothesis_id].model_dump(mode='json')
    print(json.dumps(result,indent=2,sort_keys=True)); return 0
