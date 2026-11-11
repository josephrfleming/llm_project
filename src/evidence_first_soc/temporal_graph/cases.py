"""Cases are immutable views; the append-only journal is the evolution record."""
from collections import defaultdict, deque
import networkx as nx
from .models import Case, Reason, CaseEvent, Journal
from .builder import canonical, GROUP_VERSION, HARD, refs
from evidence_first_soc.provenance import stable_id, digest

THRESHOLD=4  # Engineering grouping score, never an attack probability.

def links(graph, members=None, excluded=()):
    members=set(members if members is not None else (e.event_id for e in graph.events))
    pairs=defaultdict(list)
    for e in graph.edges:
        if e.edge_id not in excluded and e.source_node in members and e.target_node in members and e.source_node!=e.target_node:
            pairs[tuple(sorted((e.source_node,e.target_node)))].append(e)
    return {p:tuple(sorted(es,key=lambda e:e.edge_id)) for p,es in sorted(pairs.items())
        if qualifies(es)}

def qualifies(edges):
    return any(e.hardness==HARD for e in edges) or sum(e.weight for e in edges)>=THRESHOLD

def topology(graph,members=None,excluded=()):
    ids=sorted(members if members is not None else (e.event_id for e in graph.events))
    net=nx.Graph(); net.add_nodes_from(ids)
    selected=links(graph,ids,excluded)
    net.add_edges_from(selected)
    return net,selected

def catalog(graph):
    by_id={e.event_id:e for e in graph.events}
    entities=defaultdict(set); candidates=defaultdict(set); adjacency=defaultdict(set)
    edge_by_id={e.edge_id:e for e in graph.edges}
    for n in graph.nodes:
        if n.node_type.value not in ('EVENT','CANDIDATE','RAW_RECORD','SENSOR'):
            for eid in n.evidence: entities[eid].add(n.node_id)
    for c in graph.candidates:
        for eid in c.source_event_ids: candidates[eid].add(c.candidate_id)
    for e in graph.edges:
        for nid in (e.source_node,e.target_node): adjacency[nid].add(e.edge_id)
        for eid in e.supporting_event_ids: adjacency['support:'+eid].add(e.edge_id)
    return by_id,entities,candidates,adjacency,edge_by_id

def make_case(graph,members,excluded=(),case_id=None,revision=1,_catalog=None,override=None,_policy_selection=None):
    members=tuple(sorted(set(members)))
    by_id,entity_index,candidate_index,adjacency,edge_by_id=_catalog or catalog(graph)
    if not members or not set(members)<=by_id.keys(): raise ValueError('invalid case members')
    member_set=set(members)
    entity_ids=tuple(sorted({n for i in members for n in entity_index[i]}))
    candidates=tuple(sorted({n for i in members for n in candidate_index[i]}))
    included=member_set|set(entity_ids)|set(candidates)
    # Fetch by event support to avoid revisiting every edge on a popular entity.
    incident={eid for i in members for eid in adjacency[i]}
    # Entity-to-entity observed relations are indexed by their supporting events too.
    incident.update(eid for i in members for eid in adjacency['support:'+i])
    local_edges=tuple(edge_by_id[i] for i in sorted(incident))
    if graph.snapshot.grouping_policy_version.startswith('correlation/7.'):
        from evidence_first_soc.correlation.policies import evaluate
        selected_all = _policy_selection if _policy_selection is not None else evaluate(graph, excluded)[1]
        selected = {p:es for p,es in selected_all.items() if set(p)<=member_set}
        net=nx.Graph(); net.add_nodes_from(members); net.add_edges_from(selected)
    else:
        net,selected=topology(graph.model_copy(update={'edges':local_edges}),members,excluded)
    reasons=[]; visited=set()
    for root in members:
        if root in visited: continue
        visited.add(root); reasons.append(Reason(event_id=root,joined_from=None,edge_ids=(),score=0)); queue=deque([root])
        while queue:
            a=queue.popleft()
            for b in sorted(net.neighbors(a)):
                if b in visited: continue
                visited.add(b); queue.append(b); es=selected[tuple(sorted((a,b)))]
                reasons.append(Reason(event_id=b,joined_from=a,edge_ids=tuple(e.edge_id for e in es),score=sum(e.weight for e in es)))
    internal=[]; external=[]
    for e in local_edges:
        if e.edge_id in excluded: continue
        if e.source_node in included and e.target_node in included and set(e.supporting_event_ids)<=member_set: internal.append(e.edge_id)
        elif (e.source_node in included or e.target_node in included) and member_set.intersection(e.supporting_event_ids): external.append(e.edge_id)
    cid=case_id or stable_id('case3',graph.snapshot.snapshot_id,*members,*sorted(excluded))
    return Case(case_id=cid,member_event_ids=members,candidate_ids=candidates,entity_ids=entity_ids,
        internal_edge_ids=tuple(internal),external_candidate_edges=tuple(external),grouping_reasons=tuple(reasons),
        grouping_algorithm_version=graph.snapshot.grouping_policy_version,created_from_snapshot=graph.snapshot,case_revision=revision,
        provenance=refs([by_id[i] for i in members]),excluded_edge_ids=tuple(sorted(excluded)),grouping_override_reason=override)

def build_cases(graph,members=None,excluded=()):
    if graph.snapshot.grouping_policy_version.startswith('correlation/7.'):
        from evidence_first_soc.correlation.policies import build_cases as revised
        return revised(graph,members,excluded)
    net,_=topology(graph,members,excluded); lookup=catalog(graph)
    return tuple(sorted((make_case(graph,c,excluded,_catalog=lookup) for c in nx.connected_components(net)),key=lambda c:c.case_id))

def explain(graph,case):
    if case.created_from_snapshot != graph.snapshot: raise ValueError('case snapshot mismatch')
    if graph.snapshot.grouping_policy_version.startswith('correlation/7.'):
        from evidence_first_soc.correlation.policies import evaluate
        full,all_selected,_,_=evaluate(graph,case.excluded_edge_ids)
        net=full.subgraph(case.member_event_ids)
        selected={p:es for p,es in all_selected.items() if set(p)<=set(case.member_event_ids)}
    else:
        net,selected=topology(graph,case.member_event_ids,case.excluded_edge_ids)
    bridges=[]
    for a,b in sorted(tuple(sorted(p)) for p in nx.bridges(net)):
        es=selected[(a,b)]
        essential=[e.edge_id for e in es if not qualifies([other for other in es if other.edge_id!=e.edge_id])]
        test=net.copy(); test.remove_edge(a,b)
        bridges.append({'events':[a,b],'relation_edge_ids':[e.edge_id for e in es],
            'single_edge_removals_that_split':essential,'partitions':[sorted(c) for c in nx.connected_components(test)]})
    selected_ids={e.edge_id for es in selected.values() for e in es}
    relevant=[e for e in graph.edges if e.edge_id in selected_ids]
    observations=[e for e in graph.events if e.event_id in case.member_event_ids]
    missing=[]; times=dict(graph.times)
    if {'process_creation','network_connection'}<={e.event_type for e in observations} and not any(e.relation_type=='PROCESS_OPENED_CONNECTION' for e in relevant):
        missing.append('exact process-to-network linkage unavailable')
    if any(t.known_clock_offset is None for e in observations for t in [times[e.event_id]]):
        missing.append('absolute clock calibration unavailable for at least one event')
    if case.grouping_override_reason:
        missing.append('case includes explicit analyst grouping override: '+case.grouping_override_reason)
    result = {'case_id':case.case_id,'case_revision':case.case_revision,'events_included':case.member_event_ids,
        'what_caused_each_event_to_join':[r.model_dump(mode='json') for r in case.grouping_reasons],
        'strongest_grouping_relations':[e.model_dump(mode='json') for e in relevant if e.hardness==HARD or e.strength=='STRONG'],
        'weak_relations':[e.model_dump(mode='json') for e in relevant if e.hardness!=HARD],
        'missing_or_uncertain_relations':sorted(set(['temporal proximity does not establish causation',
            'missing evidence does not imply benign activity']+missing+[a for e in relevant for a in e.assumptions]+[u for e in graph.events if e.event_id in case.member_event_ids for u in e.uncertainty])),
        'counterfactual_bridges':bridges,'disconnected_components':nx.number_connected_components(net),
        'explicit_grouping_override':case.grouping_override_reason,'grouping_threshold':THRESHOLD,'score_semantics':'engineering weight, not probability',
        'provenance':[r.model_dump(mode='json') for r in case.provenance]}
    from evidence_first_soc.correlation.policies import analysis
    result['core_boundary_analysis']=analysis(graph,case)
    result['policy_version']=case.grouping_algorithm_version
    if graph.snapshot.grouping_policy_version.startswith('correlation/7.'):
        from evidence_first_soc.correlation.policies import evaluate
        _,_,attempts,hard=evaluate(graph,case.excluded_edge_ids)
        hard_parts={i:sorted(c) for c in nx.connected_components(hard) for i in c}
        result['core_membership_decisions']=[dict(event_id=i,
            reason='HARD_BACKBONE_MEMBER' if len(hard_parts[i])>1 else
                'DIRECT_ATTACHMENT_TO_IMMUTABLE_HARD_ANCHOR' if len(case.member_event_ids)>1 else 'STANDALONE_CORE_NO_QUALIFYING_ATTACHMENT',
            original_hard_component=hard_parts[i],
            promotion_support=[row for row in attempts if i in row['events'] and not row['failed_criteria']]) for i in case.member_event_ids]
    return result

def append(journal,kind,*,cases=(),retired=(),hypotheses=(),reason):
    replay(journal)
    payload=dict(sequence=len(journal.events)+1,previous_hash=digest(canonical(journal.events[-1])) if journal.events else '',
        event_type=kind,retired_case_ids=tuple(sorted(retired)),cases=tuple(cases),hypotheses=tuple(hypotheses),reason=reason)
    if not reason.strip(): raise ValueError('change reason required')
    value={k:[v.model_dump(mode='json') for v in vals] if k in ('cases','hypotheses') else vals for k,vals in payload.items()}
    event=CaseEvent(change_id=stable_id('change',canonical(value).decode()),**payload)
    result=Journal(events=journal.events+(event,)); replay(result)
    return result

def replay(journal):
    active={}; hypotheses={}; history={}; previous=''
    for number,event in enumerate(journal.events,1):
        body=event.model_dump(mode='json',exclude={'change_id'})
        if event.sequence!=number or event.previous_hash!=previous or event.change_id!=stable_id('change',canonical(body).decode()):
            raise ValueError('case journal chain mismatch')
        old={cid:active[cid] for cid in event.retired_case_ids if cid in active}
        if event.event_type=='CASE_MERGED':
            if len(old)<2 or len(event.cases)!=1 or set(event.cases[0].member_event_ids)!={i for c in old.values() for i in c.member_event_ids}:
                raise ValueError('merge must conserve membership')
        if event.event_type=='CASE_SPLIT':
            flat=[i for c in event.cases for i in c.member_event_ids]
            if len(old)!=1 or len(event.cases)<2 or len(flat)!=len(set(flat)) or set(flat)!={i for c in old.values() for i in c.member_event_ids}:
                raise ValueError('split must partition membership')
        for cid in event.retired_case_ids:
            if cid not in active: raise ValueError('retired case not active')
            del active[cid]
        for c in event.cases:
            expected=history.get(c.case_id,0)+1
            if c.case_revision!=expected: raise ValueError('case revision gap or overwrite')
            history[c.case_id]=c.case_revision; active[c.case_id]=c
        for h in event.hypotheses:
            if h.origin=='MODEL': raise ValueError('model hypotheses disabled in Phase 3')
            if h.case_id not in active: raise ValueError('hypothesis case not active')
            if h.case_revision!=active[h.case_id].case_revision or h.created_from_snapshot!=active[h.case_id].created_from_snapshot: raise ValueError('hypothesis snapshot mismatch')
            expected=hypotheses[h.hypothesis_id].revision+1 if h.hypothesis_id in hypotheses else 1
            if h.revision!=expected: raise ValueError('hypothesis revision gap or overwrite')
            hypotheses[h.hypothesis_id]=h
        occupied=set()
        for c in active.values():
            keys={(c.created_from_snapshot.snapshot_id,i) for i in c.member_event_ids}
            if occupied.intersection(keys): raise ValueError('active cases overlap in one snapshot')
            occupied.update(keys)
        previous=digest(canonical(event))
    return active,hypotheses

def create(graph):
    return append(Journal(),'CASE_CREATED',cases=build_cases(graph),reason='deterministic indexed grouping')

def merge(graph,journal,case_ids,reason):
    active,_=replay(journal)
    ids=tuple(sorted(set(case_ids)))
    if len(ids)<2 or not set(ids)<=active.keys(): raise ValueError('merge requires two active cases')
    if any(active[i].created_from_snapshot!=graph.snapshot for i in ids): raise ValueError('snapshot mismatch')
    members=sorted({e for i in ids for e in active[i].member_event_ids})
    excluded=sorted({e for i in ids for e in active[i].excluded_edge_ids})
    cid=stable_id('case3',graph.snapshot.snapshot_id,'merge',*ids,str(len(journal.events)))
    merged=make_case(graph,members,excluded,cid,override=reason)
    return append(journal,'CASE_MERGED',cases=(merged,),retired=ids,reason=reason)

def split(graph,journal,case_id,partitions,reason):
    active,_=replay(journal); old=active[case_id]
    if old.created_from_snapshot!=graph.snapshot: raise ValueError('snapshot mismatch')
    parts=[tuple(sorted(p)) for p in partitions]; flat=[e for p in parts for e in p]
    if len(parts)<2 or any(not p for p in parts) or len(flat)!=len(set(flat)) or set(flat)!=set(old.member_event_ids):
        raise ValueError('split must be an exact disjoint partition')
    membership={e:n for n,p in enumerate(parts) for e in p}
    excluded=set(old.excluded_edge_ids)
    excluded.update(e.edge_id for e in graph.edges if e.source_node in membership and e.target_node in membership and membership[e.source_node]!=membership[e.target_node])
    cases=tuple(make_case(graph,p,excluded,stable_id('case3',case_id,'split',*p,str(len(journal.events)))) for p in sorted(parts))
    return append(journal,'CASE_SPLIT',cases=cases,retired=(case_id,),reason=reason)

def recompute(graph,journal,case_id,excluded=None,members=None):
    active,_=replay(journal); old=active[case_id]
    excluded=old.excluded_edge_ids if excluded is None else tuple(excluded)
    if not set(excluded)<={e.edge_id for e in graph.edges}: raise ValueError('unknown excluded edge')
    # A new snapshot is allowed: old state remains attached to its original snapshot.
    members=tuple(members if members is not None else old.member_event_ids)
    if not set(members)<={e.event_id for e in graph.events}: raise ValueError('members absent from new snapshot')
    results=build_cases(graph,members,excluded)
    if len(results)==1:
        results=(make_case(graph,members,excluded,old.case_id,old.case_revision+1),)
    else:
        results=tuple(c.model_copy(update={'case_id':stable_id('case3',c.case_id,'recompute',str(len(journal.events)))}) for c in results)
    kind='EVENT_ADDED' if set(members)>set(old.member_event_ids) else 'EVENT_REMOVED' if set(members)<set(old.member_event_ids) else 'CASE_RECOMPUTED'
    return append(journal,kind,cases=results,retired=(case_id,),reason='recomputed from explicit snapshot and edge exclusions')
