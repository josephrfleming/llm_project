"""Byte-equivalent Phase-4/7 packets projected from a verified snapshot context."""
from evidence_first_soc.model_eval.packet import Packet
from evidence_first_soc.temporal_graph.builder import build, HARD
from evidence_first_soc.temporal_graph.cases import make_case, explain
from evidence_first_soc.temporal_graph.interface import context

def packet(graph, case, hypotheses, store, *, graph_context=None):
    from .context import GraphContext
    owner = graph_context or GraphContext(graph, store)
    owner.assert_graph(graph)
    owner.verify_sources(store)
    graph = owner.graph
    ctx = owner.project(case, hypotheses)
    events = [owner.events[i] for i in sorted(case.member_event_ids)]
    hs = tuple(sorted(ctx.active_hypotheses, key=lambda h: h.hypothesis_id))
    influences, catalog, observations = [], [], []
    for e in events:
        if e.observation_status.value != 'OBSERVED':
            raise ValueError('model or derived event cannot become observed evidence')
        row = e.model_dump(mode='json', exclude={'original_fields'})
        observations.append(row)
        for name, fact in sorted(e.facts.items()):
            influences.append(dict(event_id=e.event_id, packet_path=f'observed_events/{e.event_id}/facts/{name}',
                source_path=fact.source_path, influenceability=fact.influenceability.value,
                structured_mode='LITERAL', raw_reference=e.raw_reference.model_dump(mode='json')))
            catalog.append(dict(event_id=e.event_id, field=fact.source_path, fact_name=name))
        # Derived labels/relations/hypotheses are conservatively tainted by all supporting source fields.
    influences.append(dict(packet_path='derived_sections', structured_mode='BOTH',
        influenceability='UNKNOWN', source_event_ids=[e.event_id for e in events],
        policy='All entities, IDs, candidates, relations, hypotheses and provenance metadata retain source influence; normalization is not sanitization.',
        source_fields=[dict(event_id=e.event_id, source_path=f.source_path, influenceability=f.influenceability.value) for e in events for f in e.facts.values()],
        attacker_influenceable_ancestor=any(f.influenceability.value=='ATTACKER_INFLUENCEABLE' for e in events for f in e.facts.values())))
    return Packet(case_id=case.case_id, snapshot_id=graph.snapshot.snapshot_id, case_revision=case.case_revision,
        observed_events=tuple(observations), hard_relations=tuple(sorted((e for e in ctx.relationships if e.hardness==HARD), key=lambda e:e.edge_id)),
        soft_relations=tuple(sorted((e for e in ctx.relationships if e.hardness!=HARD), key=lambda e:e.edge_id)),
        deterministic_candidate_signals=tuple(sorted(ctx.candidate_reasons,key=lambda c:c.candidate_id)), current_hypotheses=hs,
        supporting_evidence=tuple(sorted({s.evidence_id for h in hs for s in h.supported_by})),
        contradicting_evidence=tuple(sorted({s.evidence_id for h in hs for s in h.contradicted_by})),
        missing_evidence=tuple(sorted(set(ctx.missing_evidence)|set(explain(graph,case)['missing_or_uncertain_relations']))),
        unresolved_identity=tuple(sorted((n for n in ctx.nodes if n.strength!='EXACT'),key=lambda n:n.node_id)),
        unresolved_time_ordering=tuple((i,owner.times[i]) for i in sorted(case.member_event_ids)),
        source_reference_map={e.event_id:e.raw_reference.model_dump(mode='json') for e in events},
        influenceability=tuple(influences), disclosure_catalog=tuple(catalog))
