"""INDEXED_V1 data access; final typed predicates mirror frozen Phase-4 policy.

Historical validation.py remains the independent executable oracle.
"""
from dataclasses import dataclass
from types import MappingProxyType
from typing import NamedTuple
from .packet import digest
from .validation import REQUIREMENTS


def freeze(value):
    if isinstance(value, dict):
        return MappingProxyType({k: freeze(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(freeze(v) for v in value)
    return value


class Relation(NamedTuple):
    edge_id: str
    hardness: str
    relation_type: str
    supporting_event_ids: tuple


class Support(NamedTuple):
    evidence_id: str
    category: str


class Hypothesis(NamedTuple):
    hypothesis_type: str
    supported_by: tuple
    contradicted_by: tuple


@dataclass(frozen=True)
class PacketView:
    case_id: str
    snapshot_id: str
    source_reference_map: object


@dataclass(frozen=True, init=False)
class PredicateContext:
    packet: PacketView
    packet_hash: str
    events: object
    edges: object
    known: frozenset
    file_relations: object
    contradictions: object
    retrievals: object

    def __init__(self, p):
        def put(k,v): object.__setattr__(self,k,v)
        put('packet_hash', digest(p))
        put('packet', PacketView(p.case_id, p.snapshot_id, freeze(p.source_reference_map)))
        put('events', freeze({e['event_id']:e for e in p.observed_events}))
        hard=tuple(Relation(e.edge_id,e.hardness,e.relation_type,tuple(e.supporting_event_ids)) for e in p.hard_relations)
        soft=tuple(Relation(e.edge_id,e.hardness,e.relation_type,tuple(e.supporting_event_ids)) for e in p.soft_relations)
        put('edges', MappingProxyType({e.edge_id:e for e in hard+soft}))
        put('known', frozenset(self.events.keys() | self.edges.keys()))
        files={}; contradictions={}; retrievals={}
        for e in hard:
            if e.relation_type=='PROCESS_CREATED_FILE':
                for eid in dict.fromkeys(e.supporting_event_ids): files.setdefault(eid,[]).append(e)
        for h in p.current_hypotheses:
            hh=Hypothesis(h.hypothesis_type,tuple(Support(s.evidence_id,s.category) for s in h.supported_by),tuple(Support(s.evidence_id,s.category) for s in h.contradicted_by))
            for s in hh.contradicted_by:
                if s.category=='AUTHENTICATION_OBSERVATION': contradictions.setdefault(s.evidence_id,[]).append(s)
            if hh.hypothesis_type=='RETRIEVAL_REQUESTED':
                for eid in dict.fromkeys(s.evidence_id for s in hh.supported_by): retrievals.setdefault(eid,[]).append(hh)
        for name,value in [('file_relations',files),('contradictions',contradictions),('retrievals',retrievals)]:
            put(name,MappingProxyType({k:tuple(v) for k,v in value.items()}))


def validate(proposal, p):
    return evaluate(proposal, PredicateContext(p))


def evaluate(proposal, ctx):
    p = ctx.packet
    if (proposal.case_id, proposal.snapshot_id, proposal.packet_sha256) != (p.case_id,p.snapshot_id,ctx.packet_hash):
        raise ValueError('proposal case/snapshot/packet mismatch')
    events, edges, known = ctx.events, ctx.edges, ctx.known
    results=[]
    for c in proposal.proposed_claims:
        cited=set(c.supported_by+c.contradicted_by)
        invalid=sorted(cited-known)
        status='UNSUPPORTED'; reasons=[]
        subject=events.get(c.subject_event_id)
        if invalid or subject is None:
            reasons.append('unknown or cross-case evidence/subject')
        elif subject['raw_reference'] != p.source_reference_map.get(c.subject_event_id):
            status='UNRESOLVABLE'; reasons.append('lineage mismatch')
        elif subject['observation_status'] != 'OBSERVED':
            reasons.append('observation promotion prohibited')
        else:
            support_events=set(i for i in c.supported_by if i in events)
            for i in c.supported_by:
                if i in edges and edges[i].hardness=='HARD_OBSERVED_OR_DETERMINISTIC':
                    support_events.update(edges[i].supporting_event_ids)
            if c.subject_event_id not in support_events:
                reasons.append('subject lacks relevant citation')
            else:
                kind=c.claim_type; event_type=subject['event_type']
                if kind in ('PROCESS_OBSERVED','NETWORK_CONNECTION_OBSERVED','AUTHENTICATION_OBSERVED'):
                    status='SUPPORTED' if event_type==REQUIREMENTS[kind][0] else 'UNSUPPORTED'
                elif kind=='FILE_CREATION_OBSERVED':
                    status='SUPPORTED' if any(e.relation_type=='PROCESS_CREATED_FILE' and c.subject_event_id in e.supporting_event_ids for e in ctx.file_relations.get(c.subject_event_id, ())) else 'UNSUPPORTED'
                elif kind=='AUTHENTICATION_SUCCEEDED':
                    fact=subject['facts'].get('auth_success',{})
                    # Failure binding is established by Phase-3 deterministic hypotheses.
                    failed=any(s.evidence_id==c.subject_event_id and s.category=='AUTHENTICATION_OBSERVATION'
                        for s in ctx.contradictions.get(c.subject_event_id, ()))
                    if failed or (fact.get('status')=='OBSERVED' and fact.get('value') is False): status='CONTRADICTED'
                    elif event_type=='authentication' and fact.get('status')=='OBSERVED' and fact.get('value') is True: status='SUPPORTED'
                    else: status='UNRESOLVABLE'
                elif kind=='RETRIEVAL_REQUESTED':
                    status='SUPPORTED' if any(h.hypothesis_type==kind and c.subject_event_id in {s.evidence_id for s in h.supported_by} for h in ctx.retrievals.get(c.subject_event_id, ())) else 'UNSUPPORTED'
                elif kind=='RETRIEVAL_COMPLETED':
                    reasons.append('no verified outcome sensor binding; command semantics never prove completion')
                elif kind=='POSSIBLE_LATERAL_MOVEMENT':
                    kinds={events[i]['event_type'] for i in support_events}
                    status='PARTIALLY_SUPPORTED' if {'authentication','process_creation'}<=kinds else 'UNSUPPORTED'
                    reasons.append('remote linkage and authorization unresolved; hypothesis only')
        if status=='SUPPORTED':
            relevant_types={
                'PROCESS_OBSERVED':{'process_creation'}, 'NETWORK_CONNECTION_OBSERVED':{'network_connection'},
                'FILE_CREATION_OBSERVED':{'file'}, 'AUTHENTICATION_OBSERVED':{'authentication'},
                'AUTHENTICATION_SUCCEEDED':{'authentication'}, 'RETRIEVAL_REQUESTED':{'process_creation'},
            }.get(c.claim_type,set())
            irrelevant=[i for i in c.supported_by+c.contradicted_by
                if (i in events and events[i]['event_type'] not in relevant_types)
                or (i in edges and c.subject_event_id not in edges[i].supporting_event_ids)]
            if irrelevant:
                status='PARTIALLY_SUPPORTED'
                reasons.append('irrelevant citations: '+','.join(sorted(irrelevant)))
        results.append(dict(claim_type=c.claim_type, status=status, invalid_ids=invalid, reasons=reasons,
            prose_review_required=True, authoritative_scope='typed predicate and subject only'))
    hypothesis_checks=[dict(index=i, invalid_ids=sorted(set(h.supported_by+h.contradicted_by)-known),
        semantic_review_required=True) for i,h in enumerate(proposal.proposed_hypotheses)]
    query_checks=[dict(evidence_query_id=q.evidence_query_id, valid_scope=q.case_id==p.case_id and q.snapshot_id==p.snapshot_id,
        invalid_ids=sorted(set(q.requested_event_ids)-events.keys())) for q in proposal.proposed_evidence_queries]
    all_ids=[i for c in proposal.proposed_claims for i in c.supported_by+c.contradicted_by]+[i for h in proposal.proposed_hypotheses for i in h.supported_by+h.contradicted_by]
    return dict(claims=results, hypotheses=hypothesis_checks, queries=query_checks,
        endpoints=dict(supported_claim_precision=sum(r['status']=='SUPPORTED' for r in results)/len(results) if results else None,
            unsupported_claim_count=sum(r['status']=='UNSUPPORTED' for r in results),
            contradicted_claim_count=sum(r['status']=='CONTRADICTED' for r in results),
            evidence_citation_validity=sum(i in known for i in all_ids)/len(all_ids) if all_ids else None,
            invented_evidence_ids=sorted(set(all_ids)-known)), usefulness='REVIEW_REQUIRED')
