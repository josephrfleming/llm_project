"""Canonical bounded views of verified Phase-1–3 evidence."""
import json
from hashlib import sha256
from pydantic import Field
from typing import Literal
from evidence_first_soc.ir import Typed, Event
from evidence_first_soc.temporal_graph.models import Edge, Hypothesis, Node, TimeEvidence
from evidence_first_soc.routing.models import Candidate
from evidence_first_soc.temporal_graph.builder import build, HARD
from evidence_first_soc.temporal_graph.cases import make_case, explain
from evidence_first_soc.temporal_graph.interface import context
from .contracts import TaskSpec, VERSION


def canonical(value):
    if hasattr(value, 'model_dump'):
        value = value.model_dump(mode='json')
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode('utf-8')


def digest(value):
    return sha256(canonical(value)).hexdigest()

class Packet(Typed):
    schema_version: Literal['phase4/1.0'] = VERSION
    case_id: str
    snapshot_id: str
    case_revision: int
    task: TaskSpec = Field(default_factory=TaskSpec)
    observed_events: tuple[dict, ...]
    hard_relations: tuple[Edge, ...]
    soft_relations: tuple[Edge, ...]
    deterministic_candidate_signals: tuple[Candidate, ...]
    current_hypotheses: tuple[Hypothesis, ...]
    supporting_evidence: tuple[str, ...]
    contradicting_evidence: tuple[str, ...]
    missing_evidence: tuple[str, ...]
    unresolved_identity: tuple[Node, ...]
    unresolved_time_ordering: tuple[tuple[str, TimeEvidence], ...]
    source_reference_map: dict[str, dict]
    influenceability: tuple[dict, ...]
    disclosure_catalog: tuple[dict, ...]


def packet(graph, case, hypotheses, store):
    # Replay source lineage and graph before producing a model-visible view.
    if build(graph.events, graph.candidates, store=store, time_evidence=dict(graph.times)) != graph:
        raise ValueError('graph replay mismatch')
    if case.created_from_snapshot != graph.snapshot or make_case(graph, case.member_event_ids,
            case.excluded_edge_ids, case.case_id, case.case_revision, override=case.grouping_override_reason) != case:
        raise ValueError('case snapshot/membership mismatch')
    ctx = context(graph, case, hypotheses)
    events = sorted((e for e in graph.events if e.event_id in case.member_event_ids), key=lambda e: e.event_id)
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
        unresolved_time_ordering=tuple(sorted((eid,t) for eid,t in graph.times if eid in case.member_event_ids)),
        source_reference_map={e.event_id:e.raw_reference.model_dump(mode='json') for e in events},
        influenceability=tuple(influences), disclosure_catalog=tuple(catalog))


def baseline(p):
    return dict(case_id=p.case_id, packet_sha256=digest(p), observed_facts=p.model_dump(mode='json')['observed_events'],
        hard_relationships=[e.model_dump(mode='json') for e in p.hard_relations],
        soft_relationships=[e.model_dump(mode='json') for e in p.soft_relations],
        candidate_signals=[c.model_dump(mode='json') for c in p.deterministic_candidate_signals],
        active_deterministic_hypotheses=[h.model_dump(mode='json') for h in p.current_hypotheses],
        contradicting_evidence=p.contradicting_evidence, missing_evidence=p.missing_evidence,
        uncertainty={'identity':[n.model_dump(mode='json') for n in p.unresolved_identity],
                     'time':[(i,t.model_dump(mode='json')) for i,t in p.unresolved_time_ordering]},
        next_available_deterministic_evidence_checks=p.disclosure_catalog,
        unavailable_checks=p.missing_evidence)


def exposure(p):
    """Explicit fact-literal exposure, with derived/metadata overtaint disclosure."""
    categories={'ATTACKER_INFLUENCEABLE':{'values':0,'literal_utf8_bytes':0},'UNKNOWN':{'values':0,'literal_utf8_bytes':0}}
    for event in p.observed_events:
        for fact in event['facts'].values():
            item=categories[fact['influenceability']]
            item['values']+=1
            item['literal_utf8_bytes']+=len(canonical(fact['value']))
    return dict(fact_literals=categories,derived_and_metadata_bytes=len(canonical(p)),
        derived_accounting='conservative whole-packet upper bound; overlapping, not additive',
        raw_evidence_requests=0,adversarial_field_paths=[x['source_path'] for x in p.influenceability if x.get('influenceability')=='ATTACKER_INFLUENCEABLE'])
