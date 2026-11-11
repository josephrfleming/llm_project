"""Snapshot-owned, immutable acceleration; source evidence is never cached as truth."""
from dataclasses import dataclass
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from types import MappingProxyType
from pydantic import BaseModel
from evidence_first_soc.ingest.adapters import normalize
from .builder import build
from .cases import make_case
from .models import Node, Edge, TimeEvidence, Snapshot
from evidence_first_soc.ir import RawReference

VERSION = 'graph-context/10.1'

class FrozenDict(dict):
    def _deny(self, *args, **kwargs): raise TypeError('frozen snapshot')
    __setitem__ = __delitem__ = clear = pop = popitem = setdefault = update = __ior__ = _deny

class FrozenList(list):
    def _deny(self, *args, **kwargs): raise TypeError('frozen snapshot')
    __setitem__ = __delitem__ = append = extend = insert = pop = remove = clear = sort = reverse = __iadd__ = __imul__ = _deny


def freeze(value):
    """Copy mutable containers only; share immutable typed nodes/edges/provenance."""
    if isinstance(value, (Node, Edge, TimeEvidence, Snapshot, RawReference)): return value
    if isinstance(value, BaseModel):
        changes = {k: freeze(v) for k, v in value.__dict__.items()}
        return value if all(changes[k] is v for k, v in value.__dict__.items()) else value.model_copy(update=changes)
    if isinstance(value, dict): return FrozenDict({k: freeze(v) for k, v in value.items()})
    if isinstance(value, list): return FrozenList(freeze(v) for v in value)
    if isinstance(value, tuple):
        new = tuple(freeze(v) for v in value)
        return value if all(a is b for a, b in zip(value, new)) else new
    return value


def code_hash():
    files = sorted(Path(__file__).parent.glob('*.py'))
    from evidence_first_soc.correlation import policies
    from evidence_first_soc.investigation.context import implementation_hash
    from evidence_first_soc.correlation.historical_v3.builder import implementation_hash as historical_hash
    return sha256(b''.join(p.read_bytes() for p in files) + Path(policies.__file__).read_bytes()
                  + implementation_hash().encode() + historical_hash().encode()).hexdigest()


def replay(graph, store):
    rebuilt = build(graph.events, graph.candidates, store=store, time_evidence=dict(graph.times))
    if graph.snapshot.grouping_policy_version.startswith('correlation/7.'):
        from evidence_first_soc.correlation.policies import bind, policy_name
        rebuilt = bind(rebuilt, policy_name(graph))
    if rebuilt != graph: raise ValueError('graph replay mismatch')


@dataclass(frozen=True, init=False)
class GraphContext:
    """Explicit lifetime, no process-global or historical-current snapshot cache.

    Constructing from an untrusted stored Graph always performs batch replay.
    from_events performs that authoritative build once. Reuse checks binding and
    replays raw bytes, but does not reconstruct nodes, relations or NetworkX.
    """
    graph: object
    binding: object
    nodes: object
    edges: object
    events: object
    times: object
    adjacency: object
    relations: object
    evidence_edges: object
    entities: object
    _canonical_bytes: bytes

    def __init__(self, graph, store):
        replay(graph, store)
        self._initialize(graph)

    def _initialize(self, graph):
        if hasattr(self, 'graph'): raise TypeError('frozen snapshot')
        g = freeze(graph)
        # Canonical packet encoder is the authoritative external JSON format.
        from evidence_first_soc.model_eval.packet import canonical
        encoded = canonical(g)
        binding = dict(g.snapshot.model_dump(mode='json'), context_version=VERSION,
                       acceleration_sha256=code_hash(), graph_sha256=sha256(encoded).hexdigest(),
                       representation_sha256=sha256(g.model_dump_json().encode()).hexdigest())
        nodes = {n.node_id:n for n in g.nodes}; edges = {e.edge_id:e for e in g.edges}
        adjacency = defaultdict(list); relations = defaultdict(list); evidence = defaultdict(list)
        for e in g.edges:
            for i in {e.source_node,e.target_node}: adjacency[i].append(e.edge_id)
            relations[e.relation_type].append(e.edge_id)
            for i in e.supporting_event_ids: evidence[i].append(e.edge_id)
        def index(d): return MappingProxyType({k:tuple(sorted(v)) for k,v in d.items()})
        fields = dict(graph=g,binding=freeze(binding),nodes=MappingProxyType(nodes),edges=MappingProxyType(edges),
                      events=MappingProxyType({e.event_id:e for e in g.events}),times=MappingProxyType(dict(g.times)),
                      adjacency=index(adjacency),relations=index(relations),evidence_edges=index(evidence),
                      entities=MappingProxyType({k:MappingProxyType(v) for k,v in g.indexes.items()}),
                      _canonical_bytes=encoded)
        for k,v in fields.items(): object.__setattr__(self,k,v)

    @classmethod
    def from_events(cls, events, candidates=(), *, store, time_evidence=None, policy='CURRENT_BASELINE'):
        from evidence_first_soc.correlation.policies import bind
        g = bind(build(events,candidates,store=store,time_evidence=time_evidence),policy)
        result = object.__new__(cls); result._initialize(g); return result

    def assert_binding(self, binding):
        if binding != self.binding or self.binding['acceleration_sha256'] != code_hash():
            raise ValueError('stale graph context binding')

    def assert_graph(self, graph):
        self.assert_binding(self.binding)
        if graph is self.graph: return
        from evidence_first_soc.model_eval.packet import canonical
        if graph.snapshot != self.graph.snapshot or sha256(graph.model_dump_json().encode()).hexdigest() != self.binding['representation_sha256']:
            raise ValueError('graph context snapshot/content mismatch')

    def verify_sources(self, store):
        for e in self.graph.events:
            r = store.reference(e.raw_reference.raw_record_id)
            if r != e.raw_reference or normalize(r,store.read_raw(r.raw_record_id)) != e:
                raise ValueError('graph event differs from raw replay')

    def canonical_bytes(self):
        self.assert_binding(self.binding)
        return self._canonical_bytes

    def case(self, case):
        self.assert_binding(self.binding)
        if case.created_from_snapshot != self.graph.snapshot: raise ValueError('case snapshot mismatch')
        # Existing membership policy remains authoritative, including overrides/splits.
        if make_case(self.graph,case.member_event_ids,case.excluded_edge_ids,case.case_id,
                     case.case_revision,override=case.grouping_override_reason) != case:
            raise ValueError('case snapshot/membership mismatch')
        return case

    def project(self, case, hypotheses=()):
        from .interface import CaseContext
        self.case(case)
        ids=set(case.member_event_ids)|set(case.entity_ids)|set(case.candidate_ids)
        hs=tuple(h for h in hypotheses if h.case_id==case.case_id and h.case_revision==case.case_revision
                 and h.status!='REJECTED' and h.created_from_snapshot==case.created_from_snapshot)
        return CaseContext(case_summary=case,nodes=tuple(self.nodes[i] for i in sorted(ids) if i in self.nodes),
            relationships=tuple(self.edges[i] for i in sorted(case.internal_edge_ids)),
            candidate_reasons=tuple(c for c in self.graph.candidates if c.candidate_id in case.candidate_ids),
            active_hypotheses=hs,missing_evidence=tuple(sorted({m for h in hs for m in h.missing_expected_evidence})))

    def context_index(self):
        # Existing context ranking is frozen. Caller can reuse this snapshot index.
        from evidence_first_soc.investigation.context import ContextIndex
        self.assert_binding(self.binding)
        return ContextIndex(self.graph)

    def add_event(self, event):
        return GraphDraft(self.graph.events + (event,), self.graph.candidates, dict(self.graph.times))

    def add_relation(self, relation):
        draft = GraphDraft(self.graph.events,self.graph.candidates,dict(self.graph.times))
        return draft.add_relation(relation)

    def freeze_snapshot(self):
        self.assert_binding(self.binding)
        return self


class GraphDraft:
    """Bounded streaming preparation, not a new graph policy or a daemon.

    Relations are assertions to check against the authoritative batch result,
    never externally supplied edges inserted into the evidence graph.
    """
    def __init__(self, events=(), candidates=(), times=None):
        self.events=tuple(events); self.candidates=tuple(candidates); self.times=dict(times or {}); self.relations=()
    def add_event(self,event):
        self.events += (event,); return self
    def add_relation(self,relation):
        self.relations += (relation,); return self
    def freeze_snapshot(self, *, store, policy='CURRENT_BASELINE'):
        ctx=GraphContext.from_events(self.events,self.candidates,store=store,time_evidence=self.times,policy=policy)
        if any(ctx.edges.get(e.edge_id)!=e for e in self.relations): raise ValueError('relation differs from batch authority')
        return ctx
