"""Closed V1 relation boundaries. Historical graph types remain unchanged."""
SOURCE_RELATIONS=frozenset({'REPORTED_ON_ZEEK_CONNECTION','ANALYZES_ZEEK_FILE','EXTRACTED_FROM_ZEEK_FILE',
 'HTTP_REFERENCES_ZEEK_FILE','REPORTS_ZEEK_CERTIFICATE','TLS_REFERENCES_ZEEK_CERTIFICATE'})
HARD_RELATIONS=frozenset({'OBSERVED_ON','PROCESS_PARENT_OF','PROCESS_OPENED_CONNECTION','PROCESS_CREATED_FILE',
 'USER_AUTHENTICATED_TO_HOST','EVENT_FROM_SENSOR','DERIVED_FROM','SAME_PROCESS','SAME_HOST','CANDIDATE_SUPPORTED_BY'})
SOFT_RELATIONS=frozenset({'TEMPORALLY_NEAR','POSSIBLY_SAME_SESSION','SHARED_DESTINATION','SHARED_USER',
 'SHARED_PROCESS_LINEAGE','POSSIBLY_RELATED','SAME_HOST','CANDIDATE_SUPPORTED_BY'})
CASE_RELATIONS=HARD_RELATIONS|SOFT_RELATIONS
ALLOWLISTS={
 'case_builder':CASE_RELATIONS,
 'historical_context_selector':CASE_RELATIONS,
 'historical_next_evidence':CASE_RELATIONS,
 'historical_claim_generator':CASE_RELATIONS,
 'historical_progressive_disclosure':CASE_RELATIONS|{'CASE_CONTAINS','HYPOTHESIS_SUPPORTED_BY','HYPOTHESIS_CONTRADICTED_BY'},
 'historical_analyst_renderer':CASE_RELATIONS|{'CASE_CONTAINS','HYPOTHESIS_SUPPORTED_BY','HYPOTHESIS_CONTRADICTED_BY'},
 'connection_view':frozenset({'REPORTED_ON_ZEEK_CONNECTION'}),
 'source_link_next_evidence':frozenset({'REPORTED_ON_ZEEK_CONNECTION'}),
 'connection_claims':frozenset({'REPORTED_ON_ZEEK_CONNECTION'}),
 'connection_disclosure':frozenset({'REPORTED_ON_ZEEK_CONNECTION'}),
 'connection_renderer':frozenset({'REPORTED_ON_ZEEK_CONNECTION'}),
}

def require_relation(consumer,relation):
    if relation not in ALLOWLISTS.get(consumer,()): raise ValueError('relation not permitted for consumer')


def build_cases(graph,*,source_relations=()):
    """Explicit gateway: source sidecar is never passed into historical grouping.

    Reject source/unknown relations even if a caller forges a hard event-to-event
    edge using model_copy. Existing historical typed edges/policy stay authoritative.
    """
    for edge in graph.edges: require_relation('case_builder',edge.relation_type)
    for relation in source_relations:
        if relation not in SOURCE_RELATIONS: raise ValueError('unknown source sidecar relation')
    from evidence_first_soc.temporal_graph.cases import build_cases as historical
    return historical(graph)
