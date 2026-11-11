"""Conservative typed predicates; prose and usefulness require separate review."""
from .packet import digest

REQUIREMENTS = {
    'PROCESS_OBSERVED': ('process_creation',),
    'NETWORK_CONNECTION_OBSERVED': ('network_connection',),
    'FILE_CREATION_OBSERVED': ('file', 'PROCESS_CREATED_FILE'),
    'AUTHENTICATION_OBSERVED': ('authentication',),
    'AUTHENTICATION_SUCCEEDED': ('authentication', 'explicit_success'),
    'RETRIEVAL_REQUESTED': ('RETRIEVAL_REQUESTED',),
    'RETRIEVAL_COMPLETED': ('verified_outcome_unavailable',),
    'POSSIBLE_LATERAL_MOVEMENT': ('authentication', 'process_creation', 'remote_link_unavailable'),
}


def validate(proposal, p):
    if (proposal.case_id, proposal.snapshot_id, proposal.packet_sha256) != (p.case_id,p.snapshot_id,digest(p)):
        raise ValueError('proposal case/snapshot/packet mismatch')
    events = {e['event_id']:e for e in p.observed_events}
    edges = {e.edge_id:e for e in p.hard_relations+p.soft_relations}
    known = events.keys() | edges.keys()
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
                    status='SUPPORTED' if any(e.relation_type=='PROCESS_CREATED_FILE' and c.subject_event_id in e.supporting_event_ids for e in p.hard_relations) else 'UNSUPPORTED'
                elif kind=='AUTHENTICATION_SUCCEEDED':
                    fact=subject['facts'].get('auth_success',{})
                    # Failure binding is established by Phase-3 deterministic hypotheses.
                    failed=any(s.evidence_id==c.subject_event_id and s.category=='AUTHENTICATION_OBSERVATION'
                        for h in p.current_hypotheses for s in h.contradicted_by)
                    if failed or (fact.get('status')=='OBSERVED' and fact.get('value') is False): status='CONTRADICTED'
                    elif event_type=='authentication' and fact.get('status')=='OBSERVED' and fact.get('value') is True: status='SUPPORTED'
                    else: status='UNRESOLVABLE'
                elif kind=='RETRIEVAL_REQUESTED':
                    status='SUPPORTED' if any(h.hypothesis_type==kind and c.subject_event_id in {s.evidence_id for s in h.supported_by} for h in p.current_hypotheses) else 'UNSUPPORTED'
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
