"""Deterministic disclosure levels and escaped terminal rendering."""
import json
from evidence_first_soc.temporal_graph.cases import explain
from evidence_first_soc.temporal_graph.builder import HARD


def disclosure(level, graph, case, hypotheses, envelope, suggestions, broker, reference=None):
    if not 0 <= level <= 5:
        raise ValueError('disclosure level must be 0..5')
    base = dict(level=level, case_id=case.case_id, snapshot_id=graph.snapshot.snapshot_id)
    if level == 0:
        return dict(**base, core_events=len(case.member_event_ids), contextual_events=len(envelope.contextual_event_ids),
            deferred_context=len(envelope.deferred_event_ids), hypothesis_ids=[h.hypothesis_id for h in hypotheses],
            next_evidence=[s.model_dump(mode='json') for s in suggestions], next_reference=dict(level=1, case_id=case.case_id))
    if level == 1:
        return dict(**base, grouping=explain(graph, case), event_ids=case.member_event_ids,
            edge_ids=case.internal_edge_ids, next_reference=dict(level=2, context_envelope_id=envelope.context_envelope_id),
            event_references=[dict(level=3, event_id=i) for i in case.member_event_ids])
    if level == 2:
        shown = set(envelope.contextual_event_ids)
        return dict(**base, context_envelope_id=envelope.context_envelope_id,
            entries=[x.model_dump(mode='json') for x in envelope.entries if x.event_id in shown],
            deferred_event_ids=envelope.deferred_event_ids,
            next_references=[dict(level=3, event_id=i) for i in envelope.contextual_event_ids + envelope.deferred_event_ids])
    if reference is None:
        raise ValueError('event ID required for event disclosure')
    return dict(**base, response=broker.retrieve('event_id', reference, level=level).model_dump(mode='json'))


def context_explain(case, envelope, event_id):
    if event_id in case.member_event_ids:
        return dict(event_id=event_id, membership='CORE_CASE_MEMBERSHIP', grouping_reasons=[r.model_dump(mode='json') for r in case.grouping_reasons if r.event_id == event_id])
    entry = next((x for x in envelope.entries if x.event_id == event_id), None)
    if entry is None:
        return dict(event_id=event_id, state='NOT_FOUND', reason='no context selection reason under this policy; broker can still inspect snapshot nonmembers')
    return dict(**entry.model_dump(mode='json'), core_policy=case.grouping_algorithm_version, core_threshold=4, membership='CONTEXTUAL_EVIDENCE',
        display_state='DEFERRED_BY_BUDGET' if event_id in envelope.deferred_event_ids else 'SHOWN',
        score_semantics='engineering grouping/ranking components, never attack probability')


def render(graph, case, hypotheses, envelope, suggestions):
    events = {e.event_id: e for e in graph.events}
    internal = [e for e in graph.edges if e.edge_id in case.internal_edge_ids]
    sections = [
        ('CASE ID / SNAPSHOT', dict(case_id=case.case_id, snapshot=graph.snapshot.snapshot_id, context=envelope.context_envelope_id)),
        ('WHY THIS CASE EXISTS', [r.model_dump(mode='json') for r in case.grouping_reasons]),
        ('OBSERVED CORE EVENTS', [dict(event_id=i, event_type=events[i].event_type, details_level=3) for i in case.member_event_ids]),
        ('HARD RELATIONSHIPS', [dict(edge_id=e.edge_id, relation=e.relation_type, evidence=e.supporting_event_ids) for e in internal if e.hardness == HARD]),
        ('SOFT / UNCERTAIN RELATIONSHIPS', [dict(edge_id=e.edge_id, relation=e.relation_type, evidence=e.supporting_event_ids, assumptions=e.assumptions) for e in internal if e.hardness != HARD]),
        ('CONTEXTUAL EVIDENCE', [dict(event_id=x.event_id, reasons=x.retrieval_reasons, nonmembership=x.nonmembership_reasons,
            edge_ids=x.edge_ids, pair_scores=x.pair_scores, details_level=3) for x in envelope.entries if x.event_id in envelope.contextual_event_ids]),
        ('ACTIVE HYPOTHESES', [dict(hypothesis_id=h.hypothesis_id, type=h.hypothesis_type, status=h.status) for h in hypotheses]),
        ('SUPPORTING EVIDENCE', [dict(hypothesis_id=h.hypothesis_id, evidence=[s.model_dump(mode='json') for s in h.supported_by]) for h in hypotheses]),
        ('WEAKENING / CONTRADICTORY EVIDENCE', [dict(hypothesis_id=h.hypothesis_id, evidence=[s.model_dump(mode='json') for s in h.contradicted_by]) for h in hypotheses if h.contradicted_by] +
            [dict(context_event_id=x.event_id, reasons=x.relevance_basis) for x in envelope.entries if x.event_id in envelope.contextual_event_ids and 'CONTRADICTORY_OR_WEAKENING_EVIDENCE' in x.retrieval_reasons]),
        ('MISSING EXPECTED EVIDENCE', [dict(hypothesis_id=h.hypothesis_id, categories=h.missing_expected_evidence) for h in hypotheses if h.missing_expected_evidence]),
        ('NEXT EVIDENCE TO CHECK', [dict(next_evidence_id=s.next_evidence_id, category=s.evidence_category, state=s.availability_status, targets=s.retrieval_target, expected_resolution=s.expected_resolution) for s in suggestions]),
        ('IDENTITY UNCERTAINTY', [dict(node_id=n.node_id, basis=n.identity_basis, assumptions=n.assumptions, evidence=n.evidence)
            for n in graph.nodes if n.strength != 'EXACT' and set(n.evidence) & (set(case.member_event_ids) | set(envelope.contextual_event_ids))] +
            [dict(event_id=x.event_id, uncertainty=x.identity_uncertainty) for x in envelope.entries if x.event_id in envelope.contextual_event_ids]),
        ('CLOCK / ORDERING UNCERTAINTY', [dict(event_id=i, clock=t.source_clock, timestamp=str(t.observed_timestamp), offset=t.known_clock_offset, assumptions=t.assumptions) for i, t in graph.times if i in case.member_event_ids or i in envelope.contextual_event_ids]),
        ('PROVENANCE / RAW LINKS', [dict(event_id=i, normalized_level=4, raw_level=5, raw_record_id=events[i].raw_reference.raw_record_id) for i in case.member_event_ids + envelope.contextual_event_ids]),
    ]
    # JSON string escaping prevents raw source text from injecting terminal control sequences.
    return '\n\n'.join(title + '\n' + json.dumps(value, sort_keys=True, ensure_ascii=True) for title, value in sections) + '\n'
