"""Typed evidence requirements and claim graph; no generated assertions."""
from collections import defaultdict
from evidence_first_soc.provenance import stable_id
from evidence_first_soc.temporal_graph.builder import refs, HARD, value
from evidence_first_soc.temporal_graph.hypotheses import CATEGORY, EXPECTED
from .models import NextEvidence, ClaimNode, ClaimEdge, ClaimGraph, VERSION

RESOLUTION = {
    'NETWORK_OBSERVATION': 'inspect network observations; establish process binding separately',
    'PROCESS_OBSERVATION': 'inspect machine-scoped process observations; establish connection binding separately',
    'FILE_OBSERVATION': 'inspect file-create/modification observations; do not infer retrieval completion',
    'COMMAND_SEMANTICS': 'inspect literal observed command fields; execution and outcome remain separate',
    'VERIFIED_OUTCOME': 'obtain independently verified retrieval outcome; command text is insufficient',
    'ANALYST_CONTEXT': 'obtain authorization or maintenance records for the observed activity',
    'AUTHENTICATION_OBSERVATION': 'inspect authentication records with explicit result and scoped principal',
    'CLOCK_CALIBRATION': 'verify clock-offset bounds or obtain same-clock evidence; retain independent identity requirement',
    'STABLE_IDENTITY': 'obtain stable machine-scoped account/principal or process lifetime identifiers',
    'PROCESS_NETWORK_BINDING': 'obtain machine-scoped process GUID or boot/start lifetime binding on network observation',
    'PROVENANCE_REPAIR': 'recover and verify the exact raw record and normalization binding',
}


def next_evidence(graph, case, hypotheses, envelope, broker):
    if envelope.snapshot_binding != graph.snapshot or envelope.case_id != case.case_id:
        raise ValueError('next-evidence snapshot mismatch')
    events = {e.event_id: e for e in graph.events}
    available_ids = set(case.member_event_ids) | {x.event_id for x in envelope.entries}
    present = {CATEGORY.get(events[i].event_type) for i in available_ids}
    triggers = defaultdict(set)
    for h in hypotheses:
        for category in EXPECTED[h.hypothesis_type]:
            if category in h.missing_expected_evidence:
                triggers[category].add(h.hypothesis_id)
    for entry in envelope.entries:
        if 'EXPECTED_EVIDENCE_FOR_HYPOTHESIS' in entry.retrieval_reasons:
            triggers[CATEGORY[events[entry.event_id].event_type]]
    if {'PROCESS_OBSERVATION', 'NETWORK_OBSERVATION'} <= present:
        if 'FILE_OBSERVATION' not in present:
            triggers['FILE_OBSERVATION'].update(h.hypothesis_id for h in hypotheses if 'RETRIEVAL' in h.hypothesis_type)
        # A network's own process entity is not evidence tying it to a different process event.
        if not any(e.hardness == HARD and e.relation_type == 'PROCESS_OPENED_CONNECTION' and
                   len(set(e.supporting_event_ids) & available_ids) > 1 for e in graph.edges):
            triggers['PROCESS_NETWORK_BINDING']
    elif 'NETWORK_OBSERVATION' in present and 'PROCESS_OBSERVATION' not in present:
        triggers['PROCESS_OBSERVATION']
    times = dict(graph.times)
    scopes = {times[i].source_clock for i in available_ids}
    if any(times[i].observed_timestamp is None for i in available_ids) or (len(scopes) > 1 and any(times[i].known_clock_offset is None for i in available_ids)):
        triggers['CLOCK_CALIBRATION']
    nodes = [n for n in graph.nodes if set(n.evidence) & available_ids]
    if any(n.node_type.value in ('USER', 'PROCESS') and n.strength != 'EXACT' for n in nodes) or any('IDENTITY_NOT_ESTABLISHED' in x.nonmembership_reasons for x in envelope.entries):
        triggers['STABLE_IDENTITY']
    failed = [i for i in sorted(available_ids) if broker.retrieve('event_id', i).state == 'SOURCE_UNAVAILABLE']
    if failed:
        triggers['PROVENANCE_REPAIR']
    result = []
    for category, hs in sorted(triggers.items()):
        candidates = tuple(sorted(i for i in available_ids - set(case.member_event_ids) if CATEGORY.get(events[i].event_type) == category or
            (category == 'COMMAND_SEMANTICS' and value(events[i], 'command_line'))))
        targets = tuple(failed) if category == 'PROVENANCE_REPAIR' else candidates
        statuses = [broker.retrieve('event_id', i).state for i in candidates]
        state = 'AVAILABLE_CONTEXT_ONLY' if statuses and all(s == 'AVAILABLE_CONTEXT_ONLY' for s in statuses) else 'SOURCE_UNAVAILABLE' if statuses or failed and category == 'PROVENANCE_REPAIR' else 'NOT_FOUND'
        result.append(NextEvidence(next_evidence_id=stable_id('next', case.case_id, envelope.context_envelope_id, category, VERSION),
            case_id=case.case_id, evidence_category=category,
            reason='MISSING_CORE_EXPECTED_EVIDENCE' if hs else 'UNRESOLVED_GRAPH_IDENTITY_CLOCK_OR_PROVENANCE_REQUIREMENT',
            related_hypothesis_ids=tuple(sorted(hs)), existing_contextual_candidates=candidates,
            retrieval_target=targets or ('requirement:' + category,), expected_resolution=RESOLUTION[category],
            availability_status=state, provenance=envelope.provenance, snapshot_binding=graph.snapshot))
    return tuple(result)


PREDICATES = {'process_creation': 'PROCESS_OBSERVED', 'network_connection': 'NETWORK_CONNECTION_OBSERVED',
              'authentication': 'AUTHENTICATION_OBSERVED'}


def materialize(graph, case, hypotheses, envelope, suggestions):
    events = {e.event_id: e for e in graph.events}
    nodes, edges = {}, []
    def node(identifier, kind, predicate, ids=(), provenance=None):
        nodes[identifier] = ClaimNode(node_id=identifier, node_type=kind, predicate=predicate, evidence_ids=tuple(ids),
            provenance=provenance or refs([events[i] for i in ids]) or case.provenance)
        return identifier
    def edge(a, b, relation):
        provenance = tuple({r.raw_record_id: r for n in (nodes[a], nodes[b]) for r in n.provenance}.values())
        edges.append(ClaimEdge(edge_id=stable_id('claimedge', a, b, relation), source=a, target=b, relation=relation, provenance=provenance))
    for eid in sorted(set(case.member_event_ids) | {x.event_id for x in envelope.entries}):
        e = events[eid]
        node(eid, 'OBSERVATION', CATEGORY.get(e.event_type, e.event_type), [eid])
        if e.event_type in PREDICATES:
            cid = node(stable_id('claim', case.case_id, eid), 'CLAIM', PREDICATES[e.event_type], [eid])
            edge(cid, eid, 'SUPPORTED_BY')
            edge(cid, eid, 'DERIVED_FROM')
    for h in hypotheses:
        node(h.hypothesis_id, 'HYPOTHESIS', h.hypothesis_type, provenance=h.provenance)
        for link in h.supported_by:
            edge(h.hypothesis_id, link.evidence_id, 'PARTIALLY_SUPPORTED_BY' if h.missing_expected_evidence else 'SUPPORTED_BY')
        for link in h.contradicted_by:
            edge(h.hypothesis_id, link.evidence_id, 'WEAKENED_BY')
        for assumption in h.assumptions:
            aid = node(stable_id('assumption', h.hypothesis_id, assumption), 'ASSUMPTION', assumption, provenance=h.provenance)
            edge(h.hypothesis_id, aid, 'ASSUMES')
        for category in EXPECTED[h.hypothesis_type]:
            rid = node(stable_id('requirement', h.hypothesis_id, category), 'EVIDENCE_REQUIREMENT', category, provenance=h.provenance)
            edge(h.hypothesis_id, rid, 'REQUIRES')
            if category in h.missing_expected_evidence:
                uid = node(stable_id('unknown', rid), 'UNKNOWN', 'MISSING_CORE:' + category, provenance=h.provenance)
                edge(rid, uid, 'MISSING')
                for entry in envelope.entries:
                    if CATEGORY.get(events[entry.event_id].event_type) == category:
                        edge(rid, entry.event_id, 'PARTIALLY_SUPPORTED_BY')
    for s in suggestions:
        rid = node(s.next_evidence_id, 'EVIDENCE_REQUIREMENT', s.evidence_category, provenance=s.provenance)
        for eid in s.existing_contextual_candidates:
            edge(rid, eid, 'PARTIALLY_SUPPORTED_BY')
    return ClaimGraph(case_id=case.case_id, snapshot_binding=graph.snapshot,
        nodes=tuple(nodes[i] for i in sorted(nodes)), edges=tuple(sorted({e.edge_id: e for e in edges}.values(), key=lambda x: x.edge_id)))
