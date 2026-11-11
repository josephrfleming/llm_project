"""Ephemeral snapshot/case-bound validation indexes. No cached evidence truth."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from time import perf_counter
from types import MappingProxyType, SimpleNamespace
from evidence_first_soc.model_eval.packet import digest
from evidence_first_soc.model_eval.validation import REQUIREMENTS
from evidence_first_soc.model_eval.indexed_validation import PredicateContext, evaluate
from evidence_first_soc.temporal_graph.builder import HARD

IMPLEMENTATION = 'INDEXED_V1'
VALIDATOR_VERSION = 'claim-validator-indexed/1.0.0'
VALIDATION_POLICY = 'existing-phase4-typed-predicates-and-phase5-claim-graph'


def code_hash():
    files=[Path(__file__),Path(__file__).with_name('graph.py'),
        Path(__file__).parents[1]/'investigation'/'validation.py',
        Path(__file__).parents[1]/'model_eval'/'indexed_validation.py',
        Path(__file__).parents[1]/'model_eval'/'validation.py']
    return sha256(b''.join(p.read_bytes() for p in files)).hexdigest()


class ValidationContext:
    """One synchronous batch, with owned read-only predicate projections.

    Public calls cannot swap packets or brokers into an existing context. Raw
    and normalized evidence is reverified by the original broker on every call.
    Close/invalidate before a streaming generation is replaced; rebuild is the
    only authoritative Phase-9 update operation.
    """
    def __init__(self, packet, broker):
        t=perf_counter()
        self._broker=broker
        self._packet=packet
        self._graph=broker.graph
        self._case=broker.case
        self._envelope=broker.envelope
        self._permitted=broker.permitted
        self._closed=False
        self._registry=digest(REQUIREMENTS)
        self._counts=Counter(context_builds=1)
        self._times=Counter()
        self._predicate=None
        self._binding=MappingProxyType(dict(snapshot_id=broker.graph.snapshot.snapshot_id,
            snapshot_hash=digest(broker.graph.snapshot),packet_hash=digest(packet),
            case_id=broker.case.case_id,case_revision=broker.case.case_revision,
            case_hash=digest(broker.case),context_hash=digest(dict(core=broker.envelope.core_event_ids,
                contextual=broker.envelope.contextual_event_ids,deferred=broker.envelope.deferred_event_ids)),
            graph_version=broker.graph.snapshot.graph_builder_version,
            identity_policy=broker.graph.snapshot.identity_policy_version,
            temporal_policy=broker.graph.snapshot.temporal_policy_version,
            validator_version=VALIDATOR_VERSION,implementation=IMPLEMENTATION,
            validator_code_sha256=code_hash(),validation_policy=VALIDATION_POLICY,
            requirement_registry_version=self._registry,provenance_version='existing-RawReference-flat-v1'))
        self._times['context_binding']=perf_counter()-t
        if packet.case_id==broker.case.case_id and packet.snapshot_id==broker.graph.snapshot.snapshot_id:
            self._prepare()

    @property
    def binding(self): return self._binding

    def assert_binding(self, expected):
        self._check()
        if dict(expected)!=dict(self._binding): raise ValueError('validation context binding mismatch')

    def _check(self):
        if self._closed: raise ValueError('validation context closed')
        b=self._broker
        if b.graph is not self._graph or b.case is not self._case or b.envelope is not self._envelope or b.permitted!=self._permitted or digest(REQUIREMENTS)!=self._registry:
            raise ValueError('stale validation context; rebuild required')

    def close(self):
        self._closed=True
        self._predicate=None

    invalidate=close

    def __enter__(self):
        self._check(); return self

    def __exit__(self,*args): self.close()

    def _prepare(self):
        if self._predicate is not None:
            self._counts['shared_context_hits']+=1
            return self._predicate
        t=perf_counter(); b=self._broker
        visible=tuple(b.events[i].model_dump(mode='json',exclude={'original_fields'}) for i in sorted(b.events))
        view=self._packet.model_copy(update=dict(observed_events=visible,
            source_reference_map={i:e.raw_reference.model_dump(mode='json') for i,e in b.events.items()},
            hard_relations=tuple(e for e in b.graph.edges if e.hardness==HARD),
            soft_relations=tuple(e for e in b.graph.edges if e.hardness!=HARD)))
        self._predicate=PredicateContext(view)
        self._binding=MappingProxyType(dict(self._binding,expanded_view_hash=self._predicate.packet_hash))
        self._counts.update(full_event_scans=5,full_graph_edge_scans=4,
            event_records_scanned=5*len(b.events),graph_edge_records_scanned=4*len(b.graph.edges),
            candidate_edge_records_scanned=len(view.hard_relations),
            hypothesis_records_scanned=len(view.current_hypotheses),
            namespace_ids_scanned=len(b.events)+len(b.graph.edges),
            packet_canonicalizations=1,event_index_entries=len(b.events),edge_index_entries=len(b.graph.edges))
        self._times['shared_view_and_predicate_indexes']=perf_counter()-t
        return self._predicate

    def retrieve(self, kind, reference, **kwargs):
        self._check(); self._counts[kind+'_lookups']+=1
        t=perf_counter(); response=self._broker.retrieve(kind,reference,**kwargs)
        self._times['referential_and_raw_verification']+=perf_counter()-t
        return response

    def validate_claim(self, claim):
        self._check(); self._counts['claim_lookups']+=1
        packet,b=self._packet,self._broker
        # Early returns and their ordering are identical to the legacy adapter.
        if claim.origin not in ('DETERMINISTIC','ANALYST','MODEL') or claim.node_type!='CLAIM':
            raise ValueError('expected typed claim with recognized origin')
        if packet.case_id!=b.case.case_id or packet.snapshot_id!=b.graph.snapshot.snapshot_id:
            return dict(status='UNRESOLVABLE',reasons=['case/snapshot mismatch'])
        if not claim.evidence_ids:return dict(status='UNSUPPORTED',reasons=['no cited evidence'])
        for eid in claim.evidence_ids:
            response=self.retrieve('event_id',eid,snapshot_id=packet.snapshot_id)
            if response.state not in ('AVAILABLE','AVAILABLE_CONTEXT_ONLY'):
                return dict(status='UNRESOLVABLE',reasons=[response.state])
        expected={b.events[i].raw_reference.raw_record_id:b.events[i].raw_reference for i in claim.evidence_ids}
        self._counts['provenance_lookups']+=len(claim.evidence_ids)
        if {r.raw_record_id:r for r in claim.provenance}!=expected:
            return dict(status='UNRESOLVABLE',reasons=['claim provenance mismatch'])
        ctx=self._prepare()
        # The broker may be backed by externally mutable evidence. Never reuse
        # a projection after a cited source changes, even under an unchanged ID.
        for eid in claim.evidence_ids:
            from evidence_first_soc.model_eval.indexed_validation import freeze
            if freeze(b.events[eid].model_dump(mode='json',exclude={'original_fields'}))!=ctx.events[eid]:
                raise ValueError('stale validation context event; rebuild required')
        c=SimpleNamespace(claim_type=claim.predicate,subject_event_id=claim.evidence_ids[0],supported_by=claim.evidence_ids,contradicted_by=())
        proposal=SimpleNamespace(case_id=packet.case_id,snapshot_id=packet.snapshot_id,packet_sha256=ctx.packet_hash,proposed_claims=(c,),proposed_hypotheses=(),proposed_evidence_queries=())
        self._counts['requirement_registry_lookups']+=1
        self._counts['evidence_type_lookups']+=len(claim.evidence_ids)
        self._counts['identifier_index_hits']+=len(claim.evidence_ids)
        t=perf_counter(); result=evaluate(proposal,ctx)['claims'][0];self._times['typed_predicates']+=perf_counter()-t
        return result

    def statistics(self):
        return dict(self._counts,stage_seconds=dict(self._times),binding=dict(self._binding),
            raw_verification_cache_hits=0,raw_cache_enabled=False,provenance_cache_hits=0,
            note='Raw verification and normalization are always delegated to the unchanged broker; Full scan counters include read-only top-level event/source-map copies and relation projections, but exclude recursive canonical JSON traversal. Typed candidate scans are separate. Context binding digests are separate from expanded packet canonicalizations.')
