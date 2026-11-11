"""Indexed graph data access with unchanged legacy epistemic predicates."""
from evidence_first_soc.temporal_graph.hypotheses import CATEGORY, EXPECTED
from .context import ValidationContext, IMPLEMENTATION, VALIDATOR_VERSION


def validate_claim(claim, packet, broker):
    with ValidationContext(packet, broker) as context:
        return context.validate_claim(claim)


def validate_graph(cg, graph, packet, broker, *, diagnostics=None, implementation=IMPLEMENTATION):
    if implementation == 'LEGACY_PHASE5':
        from evidence_first_soc.investigation.validation import validate_graph as legacy
        return legacy(cg, graph, packet, broker)
    if implementation != IMPLEMENTATION:
        raise ValueError('unknown validator implementation')
    with ValidationContext(packet, broker) as context:
        result = _validate_graph(cg, graph, packet, broker, context)
        if diagnostics is not None:
            diagnostics.update(context.statistics())
        return result


def _validate_graph(cg, graph, packet, broker, context):
    if cg.snapshot_binding != graph.snapshot or cg.case_id != packet.case_id:
        raise ValueError('claim graph snapshot mismatch')
    nodes = {n.node_id: n for n in cg.nodes}
    parents_by_target = {}
    for edge in cg.edges:
        if edge.relation == 'REQUIRES':
            parents_by_target.setdefault(edge.target, []).append(edge.source)
    context._counts['claim_graph_edges_indexed'] += len(cg.edges)
    if len(nodes) != len(cg.nodes) or len({e.edge_id for e in cg.edges}) != len(cg.edges):
        raise ValueError('duplicate claim graph ID')
    errors = []
    hs = {h.hypothesis_id: h for h in packet.current_hypotheses}
    for n in cg.nodes:
        for ref in n.provenance:
            if context.retrieve('provenance', ref.model_dump(mode='json')).state not in ('AVAILABLE', 'AVAILABLE_CONTEXT_ONLY'):
                errors.append(n.node_id + ': unresolved provenance')
        if not set(n.evidence_ids) <= broker.events.keys():
            errors.append(n.node_id + ': unknown evidence')
        if n.evidence_ids and set(n.evidence_ids) <= broker.events.keys():
            expected_refs = {broker.events[i].raw_reference.raw_record_id: broker.events[i].raw_reference for i in n.evidence_ids}
            if {r.raw_record_id: r for r in n.provenance} != expected_refs:
                errors.append(n.node_id + ': evidence provenance mismatch')
        if n.node_type == 'HYPOTHESIS':
            h = hs.get(n.node_id)
            if h is None or h.hypothesis_type != n.predicate or h.provenance != n.provenance:
                errors.append(n.node_id + ': hypothesis binding mismatch')
        if n.node_type == 'CLAIM' and context.validate_claim(n)['status'] != 'SUPPORTED':
            errors.append(n.node_id + ': unsupported typed claim')
        if n.node_type == 'OBSERVATION':
            if len(n.evidence_ids) != 1 or n.node_id not in broker.events or n.evidence_ids != (n.node_id,):
                errors.append(n.node_id + ': observation binding mismatch')
            elif broker.events[n.node_id].observation_status.value != 'OBSERVED' or n.predicate != CATEGORY.get(broker.events[n.node_id].event_type, broker.events[n.node_id].event_type):
                errors.append(n.node_id + ': observation promotion/category mismatch')
    allowed = {
        'SUPPORTED_BY': ({'CLAIM', 'HYPOTHESIS'}, {'OBSERVATION'}),
        'PARTIALLY_SUPPORTED_BY': ({'HYPOTHESIS', 'EVIDENCE_REQUIREMENT'}, {'OBSERVATION'}),
        'DERIVED_FROM': ({'CLAIM'}, {'OBSERVATION'}),
        'WEAKENED_BY': ({'HYPOTHESIS'}, {'OBSERVATION'}),
        'CONTRADICTED_BY': ({'HYPOTHESIS'}, {'OBSERVATION'}),
        'REQUIRES': ({'HYPOTHESIS'}, {'EVIDENCE_REQUIREMENT'}),
        'MISSING': ({'EVIDENCE_REQUIREMENT'}, {'UNKNOWN'}),
        'ASSUMES': ({'HYPOTHESIS'}, {'ASSUMPTION'}),
    }
    hs = {h.hypothesis_id: h for h in packet.current_hypotheses}
    for e in cg.edges:
        if e.source not in nodes or e.target not in nodes:
            errors.append(e.edge_id + ': missing endpoint')
            continue
        a, b = nodes[e.source], nodes[e.target]
        left, right = allowed[e.relation]
        if a.node_type not in left or b.node_type not in right:
            errors.append(e.edge_id + ': epistemic relation mismatch; missing is not negative evidence')
        expected = {r.raw_record_id: r for n in (a, b) for r in n.provenance}
        if {r.raw_record_id: r for r in e.provenance} != expected:
            errors.append(e.edge_id + ': relation provenance mismatch')
        if a.node_type == 'CLAIM' and b.node_id not in a.evidence_ids:
            errors.append(e.edge_id + ': claim relation not supported by its citations')
        if e.relation == 'REQUIRES':
            h = hs.get(a.node_id)
            if h is None or b.predicate not in EXPECTED[h.hypothesis_type]:
                errors.append(e.edge_id + ': unregistered hypothesis requirement')
        if e.relation == 'ASSUMES':
            h = hs.get(a.node_id)
            if h is None or b.predicate not in h.assumptions:
                errors.append(e.edge_id + ': unbound assumption')
        if e.relation == 'MISSING':
            parents = [hs.get(source) for source in parents_by_target.get(a.node_id, ())]
            context._counts['missing_parent_index_lookups'] += 1
            context._counts['missing_parent_edge_visits'] += len(parents)
            if not parents or any(h is None or a.predicate not in h.missing_expected_evidence for h in parents) or b.predicate != 'MISSING_CORE:' + a.predicate:
                errors.append(e.edge_id + ': missing requirement not established')
        if a.node_type == 'EVIDENCE_REQUIREMENT' and b.node_type == 'OBSERVATION' and a.predicate != b.predicate:
            errors.append(e.edge_id + ': required evidence category mismatch')
        if a.node_type == 'HYPOTHESIS' and b.node_type == 'OBSERVATION':
            h = hs.get(a.node_id)
            links = (h.contradicted_by if e.relation in ('WEAKENED_BY', 'CONTRADICTED_BY') else h.supported_by) if h else ()
            if b.node_id not in {x.evidence_id for x in links}:
                errors.append(e.edge_id + ': unsupported hypothesis relationship')
    return dict(schema_valid=True, evidentially_valid=not errors, errors=sorted(set(errors)),
        invariant='SCHEMA_VALID != EVIDENTIARILY_VALID', origins=('DETERMINISTIC', 'ANALYST', 'MODEL'))
