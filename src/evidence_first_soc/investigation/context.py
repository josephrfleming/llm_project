"""Linear index construction; posting-list retrieval, never a source cross product."""
from collections import defaultdict, Counter
from bisect import bisect_left
from pathlib import Path
from evidence_first_soc.provenance import stable_id, digest
from evidence_first_soc.model_eval.packet import canonical
from evidence_first_soc.temporal_graph.builder import HARD, value, refs
from evidence_first_soc.temporal_graph.cases import catalog, make_case, THRESHOLD
from evidence_first_soc.temporal_graph.hypotheses import CATEGORY
from evidence_first_soc.temporal_graph.time import compare
from .models import VERSION, Budget, ContextEntry, Envelope


def implementation_hash():
    return digest(b''.join(p.name.encode() + p.read_bytes() for p in sorted(Path(__file__).parent.glob('*.py'))))


class ContextIndex:
    def __init__(self, graph):
        self.graph = graph
        self.boundary_attempts = defaultdict(list)
        if graph.snapshot.grouping_policy_version.startswith('correlation/7.'):
            from evidence_first_soc.correlation.policies import evaluate
            for row in evaluate(graph)[2]:
                if row['failed_criteria']:
                    for eid in row['events']: self.boundary_attempts[eid].append(row)
        self.events, self.entities, self.candidates, self.adjacency, self.edges = catalog(graph)
        self.times = dict(graph.times)
        self.nodes = {n.node_id: n for n in graph.nodes}
        self.postings = defaultdict(set)
        self.keys = defaultdict(set)
        self.categories = defaultdict(set)
        self.routing = defaultdict(set)
        self.source_buckets = defaultdict(set)
        def add(eid, kind, key):
            self.postings[kind, key].add(eid)
            self.keys[eid].add((kind, key))
        # Reuse scoped Phase-3 indexes. Text indexes below are discovery only.
        for kind, index in graph.indexes.items():
            for key, ids in index.items():
                for eid in ids:
                    add(eid, kind, key)
        for e in graph.events:
            self.categories[CATEGORY.get(e.event_type, e.event_type)].add(e.event_id)
            if value(e, 'command_line'):
                self.categories['COMMAND_SEMANTICS'].add(e.event_id)
            for field in ('host', 'process_guid', 'user', 'dst_ip', 'src_ip', 'dns_name', 'filename'):
                if value(e, field):
                    add(e.event_id, 'literal:' + field, value(e, field))
            if e.timestamp:
                # Source inventory neighborhood is a retrieval heuristic, NOT clock comparison.
                self.source_buckets[e.source, e.sensor, int(e.timestamp.timestamp() // 60)].add(e.event_id)
        for c in graph.candidates:
            for eid in c.source_event_ids:
                self.routing[eid].add(c.routing_decision.value)

    def retrieve(self, case, hypotheses, budget, requested=()):
        core = set(case.member_event_ids)
        hits = defaultdict(set)
        def hit(ids, basis):
            for eid in ids:
                if eid not in core:
                    hits[eid].add(basis)
        for eid in sorted(core):
            for kind, key in sorted(self.keys[eid]):
                hit(self.postings[kind, key], kind + '=' + key)
            incident = self.adjacency[eid] | self.adjacency['support:' + eid]
            for edge_id in sorted(incident):
                edge = self.edges[edge_id]
                hit(edge.supporting_event_ids, 'external_edge=' + edge_id)
                hit({edge.source_node, edge.target_node} & self.events.keys(), 'external_edge=' + edge_id)
            e = self.events[eid]
            if e.timestamp:
                bucket = int(e.timestamp.timestamp() // 60)
                radius = budget.neighborhood_seconds // 60 + 1
                for b in range(bucket - radius, bucket + radius + 1):
                    hit(self.source_buckets[e.source, e.sensor, b], 'source_inventory_neighborhood=' + eid)
        if not set(requested) <= self.events.keys():
            raise ValueError('requested context outside snapshot')
        hit(requested, 'analyst_requested')
        expected = {cat for h in hypotheses for cat in h.missing_expected_evidence}
        # Opposite observation is useful for a graph-link gap even with no existing hypothesis.
        kinds = {self.events[i].event_type for i in core}
        if 'network_connection' in kinds:
            expected.add('PROCESS_OBSERVATION')
        if 'process_creation' in kinds:
            expected.add('NETWORK_OBSERVATION')
        core_times = sorted(self.events[i].timestamp.timestamp() for i in core if self.events[i].timestamp)
        core_clocks = {self.times[i].source_clock for i in core}
        uncalibrated_clocks = {self.times[i].source_clock for i in core if self.times[i].known_clock_offset is None}
        missing_time = any(self.times[i].observed_timestamp is None for i in core)
        entries = []
        for eid, basis in sorted(hits.items()):
            e = self.events[eid]
            direct = [self.edges[i] for i in self.adjacency[eid] | self.adjacency['support:' + eid]
                      if set(self.edges[i].supporting_event_ids) & core]
            direct = sorted(direct, key=lambda x: x.edge_id)
            # Clamp weak discovery to a nominal-time window. Strong external edges and explicit
            # requests are independently relevant. Unknown times require direct relation/request.
            t = e.timestamp.timestamp() if e.timestamp else None
            pos = bisect_left(core_times, t - budget.neighborhood_seconds) if t is not None else len(core_times)
            nominal_near = pos < len(core_times) and core_times[pos] <= t + budget.neighborhood_seconds
            if not nominal_near and not direct and eid not in requested:
                continue
            reasons = set()
            if direct:
                reasons.add('EXTERNAL_EDGE_TO_CASE')
            pairs = defaultdict(int)
            for edge in direct:
                if edge.source_node == eid and edge.target_node in core:
                    pairs[edge.target_node] += edge.weight
                elif edge.target_node == eid and edge.source_node in core:
                    pairs[edge.source_node] += edge.weight
            if any(0 < score < THRESHOLD for score in pairs.values()):
                reasons.add('NEAR_GROUPING_THRESHOLD')
            if any(x.startswith(('literal:dst_ip=', 'literal:src_ip=', 'literal:dns_name=', 'destination_ip=', 'domain=')) for x in basis):
                reasons.add('SHARED_DESTINATION')
            if any(x.startswith(('user=', 'literal:user=')) for x in basis):
                reasons.add('SHARED_USER_UNRESOLVED_IDENTITY')
            if any(not x.startswith(('source_inventory_', 'external_edge=', 'analyst_requested')) for x in basis):
                reasons.add('SHARED_ENTITY_WEAK')
            clock = self.times[eid]
            unresolved = missing_time or clock.observed_timestamp is None or bool(uncalibrated_clocks - {clock.source_clock}) or (clock.known_clock_offset is None and bool(core_clocks - {clock.source_clock}))
            if unresolved and nominal_near:
                reasons.add('TEMPORALLY_RELEVANT_UNRESOLVED_CLOCK')
            if CATEGORY.get(e.event_type) in expected:
                reasons.add('EXPECTED_EVIDENCE_FOR_HYPOTHESIS')
                basis.add('expected_category=' + CATEGORY[e.event_type])
            fact = e.facts.get('auth_success')
            code = e.original_fields.get('EventID', e.original_fields.get('System', {}).get('EventID'))
            if e.event_type == 'authentication' and (str(code) == '4625' or (fact and fact.value is False)) and ('authentication' in kinds or 'process_creation' in kinds):
                reasons.add('CONTRADICTORY_OR_WEAKENING_EVIDENCE')
                basis.add('explicit_authentication_failure; scope/link to hypothesis remains unestablished')
            if self.routing[eid] and 'INVESTIGATE' not in self.routing[eid]:
                reasons.add('ROUTED_CONTEXT_ONLY')
            if eid in requested:
                reasons.add('ANALYST_REQUESTED_CONTEXT')
            if not reasons:
                continue  # Time proximity alone is not sufficient to display every nearby log.
            non = {'CASE_BOUNDARY_POLICY'}
            if pairs and all(s < THRESHOLD for s in pairs.values()) and not any(x.hardness == HARD for x in direct):
                non.add('BELOW_GROUPING_THRESHOLD')
            if direct and all(x.hardness != HARD for x in direct):
                non.add('SOFT_EDGES_ONLY')
            identities = tuple(self.nodes[i] for i in sorted(self.entities[eid]))
            identity = tuple(sorted({a for n in identities for a in n.assumptions} |
                {'context retrieval does not establish shared machine, process lifetime, or principal identity'}))
            if not any(x.hardness == HARD for x in direct):
                non.add('IDENTITY_NOT_ESTABLISHED')
            if unresolved:
                non.add('CLOCK_ORDER_UNRESOLVED')
            if not direct:
                non.add('SOURCE_SCOPE_UNCERTAIN')
            if 'ROUTED_CONTEXT_ONLY' in reasons:
                non.add('ROUTING_STATE_NOT_INVESTIGATE')
            components = dict(hard_external_edge=8 * int(any(x.hardness == HARD for x in direct)),
                soft_relations=sum(x.hardness != HARD for x in direct),
                relation_strength=sum(x.strength == 'STRONG' for x in direct),
                expected_category=3 * int('EXPECTED_EVIDENCE_FOR_HYPOTHESIS' in reasons),
                weakening=3 * int('CONTRADICTORY_OR_WEAKENING_EVIDENCE' in reasons),
                shared_scoped_identity=2 * int(any(x.startswith(('process=', 'auth_session=')) for x in basis)),
                nominal_time_neighborhood=int(nominal_near))
            rejected = tuple(row for row in self.boundary_attempts[eid] if core.intersection(row['events']))
            for row in rejected:
                basis.add('failed_core_promotion=' + ','.join(row['failed_criteria']))
            entries.append(ContextEntry(event_id=eid, bridge_evidence=rejected, retrieval_reasons=tuple(sorted(reasons)), relevance_basis=tuple(sorted(basis)),
                nonmembership_reasons=tuple(sorted(non)), edge_ids=tuple(x.edge_id for x in direct), pair_scores=dict(sorted(pairs.items())),
                ranking_components=components, identity_uncertainty=identity,
                temporal_uncertainty=('nominal timestamps used only for retrieval; no causal-chain inference',) +
                    (('cross-clock order unresolved; calibration and independent join evidence needed',) if unresolved else ()),
                clock_scope=self.times[eid], identity_basis=identities, provenance=(e.raw_reference,),
                strengthening_requirements=('obtain machine-scoped process GUID or boot/start lifetime binding',
                    'obtain stable principal identifiers for account equivalence') +
                    (('verify clock offsets or obtain same-clock evidence; calibration alone does not establish a link',) if unresolved else ())))
        return tuple(sorted(entries, key=lambda x: (-sum(x.ranking_components.values()), x.event_id)))


def select(graph, case, hypotheses=(), *, budget=Budget(), index=None, requested=()):
    if case.created_from_snapshot != graph.snapshot or make_case(graph, case.member_event_ids,
            case.excluded_edge_ids, case.case_id, case.case_revision, override=case.grouping_override_reason) != case:
        raise ValueError('case snapshot/membership mismatch')
    if any(h.case_id != case.case_id or h.created_from_snapshot != graph.snapshot or h.case_revision != case.case_revision for h in hypotheses):
        raise ValueError('hypothesis snapshot mismatch')
    index = index or ContextIndex(graph)
    if index.graph != graph:
        raise ValueError('context index snapshot mismatch')
    entries = index.retrieve(case, hypotheses, budget, requested)
    shown, deferred, counts = [], [], Counter()
    for e in entries:
        if len(shown) >= budget.maximum_events or any(counts[r] >= budget.maximum_per_category for r in e.retrieval_reasons):
            deferred.append(e.event_id)
        else:
            shown.append(e.event_id)
            counts.update(e.retrieval_reasons)
    edge_ids = {i for e in entries if e.event_id in shown for i in e.edge_ids}
    entity_ids = {n for eid in shown for n in index.entities[eid]}
    body = dict(case_id=case.case_id, case_revision=case.case_revision, core_event_ids=case.member_event_ids,
        contextual_event_ids=tuple(shown), contextual_entities=tuple(index.nodes[i] for i in sorted(entity_ids)),
        contextual_edges=tuple(index.edges[i] for i in sorted(edge_ids)), entries=entries,
        deferred_event_ids=tuple(deferred), budget=budget, snapshot_binding=graph.snapshot,
        selection_policy_version=VERSION, implementation_sha256=implementation_hash(),
        provenance=refs([index.events[i] for i in sorted(set(case.member_event_ids) | {x.event_id for x in entries})]))
    # Entries retain reasons for deferred candidates; the compact view displays only shown IDs.
    serial = {k: v.model_dump(mode='json') if hasattr(v, 'model_dump') else
        [x.model_dump(mode='json') if hasattr(x, 'model_dump') else x for x in v] if isinstance(v, tuple) else v for k, v in body.items()}
    return Envelope(context_envelope_id=stable_id('context', canonical(serial).decode()), **body)
