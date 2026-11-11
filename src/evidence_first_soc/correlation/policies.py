"""Versioned Phase-7 core policy. No truth ledger or routing decisions are inputs."""
from collections import defaultdict, Counter
from pathlib import Path
import networkx as nx
from evidence_first_soc.temporal_graph.builder import HARD, SOFT, canonical, refs
from evidence_first_soc.temporal_graph.time import nearby
from evidence_first_soc.temporal_graph.models import Edge, Reason
from evidence_first_soc.provenance import stable_id, digest

VERSION='correlation/7.1.0'
POLICIES=('CURRENT_BASELINE','HARD_BACKBONE','ANCHOR_GATED_SOFT_PROMOTION','MULTI_SIGNAL_PROMOTION','BRIDGE_VETO')
FAMILIES={'TEMPORALLY_NEAR':'TEMPORAL','SAME_HOST':'HOST','SHARED_USER':'USER',
 'SHARED_DESTINATION':'DESTINATION','SHARED_PROCESS_LINEAGE':'PROCESS_LINEAGE',
 'POSSIBLY_SAME_SESSION':'AUTH_CONTEXT','POSSIBLY_RELATED':'HYPOTHESIS_REQUIREMENT',
 'CANDIDATE_SUPPORTED_BY':'CANDIDATE_SIGNAL'}
SPECIFICITY={'HOST':'HIGH_SPECIFICITY','TEMPORAL':'LOW_SPECIFICITY','USER':'LOW_OR_MEDIUM_SPECIFICITY',
 'DESTINATION':'CONTEXT_DEPENDENT','PROCESS_LINEAGE':'CONTEXT_DEPENDENT','AUTH_CONTEXT':'CONTEXT_DEPENDENT',
 'HYPOTHESIS_REQUIREMENT':'CONTEXT_DEPENDENT','CANDIDATE_SIGNAL':'CONTEXT_DEPENDENT'}

def family(edge): return FAMILIES.get(edge.relation_type,'OBSERVED_RELATION')
def policy_name(graph):
    v=graph.snapshot.grouping_policy_version
    if v.startswith(VERSION+'/'):
        name=v[len(VERSION)+1:]
        if name not in POLICIES[1:]: raise ValueError('unknown correlation policy')
        return name
    if v!='grouping/3.0.0': raise ValueError('unknown historical grouping policy')
    return 'CURRENT_BASELINE'

def pairs(graph):
    ids={e.event_id for e in graph.events}; result=defaultdict(list)
    for edge in graph.edges:
        if edge.source_node in ids and edge.target_node in ids and edge.source_node!=edge.target_node:
            result[tuple(sorted((edge.source_node,edge.target_node)))].append(edge)
    return result

def hard_components(graph):
    net=nx.Graph(); net.add_nodes_from(e.event_id for e in graph.events)
    net.add_edges_from(p for p,es in pairs(graph).items() if any(e.hardness==HARD for e in es))
    return tuple(sorted((tuple(sorted(c)) for c in nx.connected_components(net)))),net

def bind(graph, policy):
    """Create a distinct snapshot; retain every historical edge and its provenance.

    Materialize direct host-index joins to immutable hard anchors. This closes sparse
    adjacency's visibility gap without allowing weak events to propagate membership.
    """
    if policy not in POLICIES: raise ValueError('unknown policy')
    if policy=='CURRENT_BASELINE': return graph
    if graph.snapshot.grouping_policy_version!='grouping/3.0.0': raise ValueError('bind requires historical source graph')
    components,_=hard_components(graph); anchors={i for c in components if len(c)>1 for i in c}
    by_id={e.event_id:e for e in graph.events}; times=dict(graph.times); existing=pairs(graph)
    keys=defaultdict(dict)
    for kind,index in graph.indexes.items():
        for key,ids in index.items():
            for i in ids: keys[i][kind]=key
    added=[]
    for ids in graph.indexes['host'].values():
        for a in sorted(set(ids)&anchors):
            for b in sorted(set(ids)-anchors):
                if not nearby(times[a],times[b]): continue
                present={e.relation_type for e in existing.get(tuple(sorted((a,b))),())}
                shared={k for k in keys[a] if keys[a][k]==keys[b].get(k)}
                for kind,rel,weight in [('host','SAME_HOST',2),('host','TEMPORALLY_NEAR',1),('user','SHARED_USER',1),('destination_ip','SHARED_DESTINATION',1)]:
                    if kind not in shared or rel in present: continue
                    support=tuple(sorted((a,b))); eid=stable_id('gedge',VERSION,'direct-anchor',rel,*support,graph.snapshot.snapshot_id)
                    added.append(Edge(edge_id=eid,relation_type=rel,source_node=a,target_node=b,supporting_event_ids=support,
                        derivation='indexed.direct_to_immutable_hard_anchor',derivation_version=VERSION,
                        epistemic_status='HEURISTIC',hardness=SOFT,strength='WEAK',temporal_scope=tuple(times[i] for i in support),
                        provenance=refs([by_id[i] for i in support]),weight=weight,
                        assumptions=('shared scoped host and nearby same-clock observations are contextual, not causal',)))
    edges=tuple(sorted((*graph.edges,*added),key=lambda e:e.edge_id))
    version=VERSION+'/'+policy
    snapshot=graph.snapshot.model_copy(update={'grouping_policy_version':version,
        'snapshot_id':stable_id('snapshot',graph.snapshot.snapshot_id,version,digest(Path(__file__).read_bytes()),digest(canonical([e.model_dump(mode='json') for e in added])))})
    return graph.model_copy(update={'snapshot':snapshot,'edges':edges})

def evaluate(graph, excluded=()):
    """Return accepted pair relations plus auditable rejected attempts. One pass only."""
    policy=policy_name(graph); excluded=set(excluded)
    ps={p:[e for e in es if e.edge_id not in excluded] for p,es in pairs(graph).items()}
    hard=nx.Graph(); hard.add_nodes_from(e.event_id for e in graph.events)
    hard.add_edges_from(p for p,es in ps.items() if any(e.hardness==HARD for e in es))
    components=tuple(sorted(tuple(sorted(c)) for c in nx.connected_components(hard)))
    component={i:c[0] for c in components for i in c}; sizes={c[0]:len(c) for c in components}
    accepted={p:tuple(es) for p,es in ps.items() if any(e.hardness==HARD for e in es)}
    hosts={i:key for key,ids in graph.indexes['host'].items() for i in ids}
    attempts=[]; eligible=defaultdict(list)
    for (a,b),es in sorted(ps.items()):
        if not es or component[a]==component[b]: continue
        families={family(e) for e in es}; score=sum(max((e.weight for e in es if family(e)==f),default=0) for f in families)
        established_a=sizes[component[a]]>1; established_b=sizes[component[b]]>1
        failed=[]
        if policy=='HARD_BACKBONE': failed.append('SOFT_CONTEXT_ONLY')
        if established_a and established_b: failed.append('ESTABLISHED_CORE_BRIDGE_VETO')
        if not established_a and not established_b: failed.append('NO_ESTABLISHED_HARD_ANCHOR')
        if hosts.get(a) is None or hosts.get(a)!=hosts.get(b): failed.append('CROSS_HOST_REQUIRES_OBSERVED_BINDING')
        if score < (3 if policy=='MULTI_SIGNAL_PROMOTION' else 4): failed.append('INSUFFICIENT_DIRECT_SUPPORT')
        if policy=='MULTI_SIGNAL_PROMOTION' and not {'HOST','TEMPORAL'}<=families: failed.append('DISTINCT_HOST_TEMPORAL_REQUIRED')
        if policy=='BRIDGE_VETO' and (len(families)<2 or not families&{'AUTH_CONTEXT','PROCESS_LINEAGE'}): failed.append('STRONGER_INDEPENDENT_FAMILY_REQUIRED')
        row=dict(events=[a,b],component_ids=[component[a],component[b]],relation_edge_ids=[e.edge_id for e in es],
            relations=[dict(relation=e.relation_type,family=family(e),strength=e.strength,weight=e.weight,
                specificity=SPECIFICITY.get(family(e),'HIGH_SPECIFICITY')) for e in es],independent_families=sorted(families),score=score,failed_criteria=failed)
        attempts.append(row)
        if not failed:
            outside=b if established_a else a; anchor=component[a] if established_a else component[b]
            eligible[outside].append((anchor,(a,b),row))
    for outside,choices in sorted(eligible.items()):
        if len({x[0] for x in choices})>1:
            for _,_,row in choices: row['failed_criteria'].append('AMBIGUOUS_MULTIPLE_ANCHORS_BRIDGE_VETO')
        else:
            for _,pair,row in choices: accepted[pair]=tuple(ps[pair])
    net=nx.Graph(); net.add_nodes_from(hard); net.add_edges_from(accepted)
    return net,accepted,attempts,hard

def build_cases(graph,members=None,excluded=()):
    from evidence_first_soc.temporal_graph.cases import make_case, catalog
    net,selected,_,_=evaluate(graph,excluded)
    if members is not None: net=net.subgraph(members)
    lookup=catalog(graph)
    return tuple(sorted((make_case(graph,c,excluded,_catalog=lookup,_policy_selection=selected) for c in nx.connected_components(net)),key=lambda c:c.case_id))

def analysis(graph, case):
    from evidence_first_soc.temporal_graph.cases import topology
    if policy_name(graph)=='CURRENT_BASELINE':
        net,selected=topology(graph); _,hard=hard_components(graph); attempts=[]
    else: net,selected,attempts,hard=evaluate(graph,case.excluded_edge_ids)
    members=set(case.member_event_ids); local=net.subgraph(members); hh=hard.subgraph(members)
    weak=nx.Graph(); weak.add_nodes_from(members)
    weak.add_edges_from(p for p,es in selected.items() if set(p)<=members and not any(e.hardness==HARD for e in es))
    bridges=[dict(events=sorted((a,b)),edge_ids=[e.edge_id for e in selected[tuple(sorted((a,b)))]],
        flag='WEAK_ONLY_BRIDGE' if not any(e.hardness==HARD for e in selected[tuple(sorted((a,b)))]) else 'HARD_BRIDGE') for a,b in nx.bridges(local)]
    return dict(policy=graph.snapshot.grouping_policy_version,bridge_edges=bridges,articulation_points=sorted(nx.articulation_points(local)),
        hard_components=[sorted(c) for c in nx.connected_components(hh)],weak_only_components=[sorted(c) for c in nx.connected_components(weak)],
        relation_family_composition=dict(Counter(family(e) for p,es in selected.items() if set(p)<=members for e in es)),
        flags=['WEAK_ONLY_BRIDGE'] if nx.number_connected_components(hh)>1 else [],
        rejected_bridges=[r for r in attempts if r['failed_criteria'] and members.intersection(r['events'])])
