"""The Phase-4 typed predicate validator applies equally to all claim origins."""
from types import SimpleNamespace
from evidence_first_soc.model_eval.packet import digest
from evidence_first_soc.model_eval.validation import validate as validate_phase4
from evidence_first_soc.temporal_graph.builder import HARD
from evidence_first_soc.temporal_graph.hypotheses import CATEGORY, EXPECTED


def validate_claim(claim, packet, broker):
    # ClaimNode is schema checked independently. Origin never changes evidence privileges.
    if claim.origin not in ('DETERMINISTIC', 'ANALYST', 'MODEL') or claim.node_type != 'CLAIM':
        raise ValueError('expected typed claim with recognized origin')
    if packet.case_id != broker.case.case_id or packet.snapshot_id != broker.graph.snapshot.snapshot_id:
        return dict(status='UNRESOLVABLE', reasons=['case/snapshot mismatch'])
    if not claim.evidence_ids:
        return dict(status='UNSUPPORTED', reasons=['no cited evidence'])
    for eid in claim.evidence_ids:
        response = broker.retrieve('event_id', eid, snapshot_id=packet.snapshot_id)
        if response.state not in ('AVAILABLE', 'AVAILABLE_CONTEXT_ONLY'):
            return dict(status='UNRESOLVABLE', reasons=[response.state])
    expected = {broker.events[i].raw_reference.raw_record_id: broker.events[i].raw_reference for i in claim.evidence_ids}
    if {r.raw_record_id: r for r in claim.provenance} != expected:
        return dict(status='UNRESOLVABLE', reasons=['claim provenance mismatch'])
    # Expand validation visibility without changing the historical packet or its core members.
    visible = tuple(broker.events[i].model_dump(mode='json', exclude={'original_fields'}) for i in sorted(broker.events))
    view = packet.model_copy(update=dict(observed_events=visible,
        source_reference_map={i: e.raw_reference.model_dump(mode='json') for i, e in broker.events.items()},
        hard_relations=tuple(e for e in broker.graph.edges if e.hardness == HARD),
        soft_relations=tuple(e for e in broker.graph.edges if e.hardness != HARD)))
    c = SimpleNamespace(claim_type=claim.predicate, subject_event_id=claim.evidence_ids[0],
        supported_by=claim.evidence_ids, contradicted_by=())
    proposal = SimpleNamespace(case_id=view.case_id, snapshot_id=view.snapshot_id, packet_sha256=digest(view),
        proposed_claims=(c,), proposed_hypotheses=(), proposed_evidence_queries=())
    return validate_phase4(proposal, view)['claims'][0]


def validate_graph(cg, graph, packet, broker):
    if cg.snapshot_binding != graph.snapshot or cg.case_id != packet.case_id:
        raise ValueError('claim graph snapshot mismatch')
    nodes = {n.node_id: n for n in cg.nodes}
    if len(nodes) != len(cg.nodes) or len({e.edge_id for e in cg.edges}) != len(cg.edges):
        raise ValueError('duplicate claim graph ID')
    errors = []
    hs = {h.hypothesis_id: h for h in packet.current_hypotheses}
    for n in cg.nodes:
        for ref in n.provenance:
            if broker.retrieve('provenance', ref.model_dump(mode='json')).state not in ('AVAILABLE', 'AVAILABLE_CONTEXT_ONLY'):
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
        if n.node_type == 'CLAIM' and validate_claim(n, packet, broker)['status'] != 'SUPPORTED':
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
            parents = [hs.get(x.source) for x in cg.edges if x.target == a.node_id and x.relation == 'REQUIRES']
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
