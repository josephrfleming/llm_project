"""Snapshot-bound investigation contracts, separate from core grouping."""
from typing import Literal
from pydantic import Field
from evidence_first_soc.ir import Typed, RawReference
from evidence_first_soc.temporal_graph.models import Snapshot, Node, Edge, TimeEvidence

VERSION = 'investigation/5.1.0'
Origin = Literal['DETERMINISTIC', 'ANALYST', 'MODEL']
Relevance = Literal['NEAR_GROUPING_THRESHOLD', 'SHARED_ENTITY_WEAK', 'SHARED_DESTINATION',
    'SHARED_USER_UNRESOLVED_IDENTITY', 'TEMPORALLY_RELEVANT_UNRESOLVED_CLOCK',
    'EXTERNAL_EDGE_TO_CASE', 'EXPECTED_EVIDENCE_FOR_HYPOTHESIS',
    'CONTRADICTORY_OR_WEAKENING_EVIDENCE', 'ROUTED_CONTEXT_ONLY', 'ANALYST_REQUESTED_CONTEXT']
Nonmembership = Literal['BELOW_GROUPING_THRESHOLD', 'IDENTITY_NOT_ESTABLISHED',
    'CLOCK_ORDER_UNRESOLVED', 'SOFT_EDGES_ONLY', 'ROUTING_STATE_NOT_INVESTIGATE',
    'CASE_BOUNDARY_POLICY', 'SOURCE_SCOPE_UNCERTAIN']
State = Literal['AVAILABLE', 'AVAILABLE_CONTEXT_ONLY', 'AVAILABLE_RAW_ONLY', 'NOT_FOUND',
    'NOT_IN_SNAPSHOT', 'NOT_PERMITTED', 'IDENTITY_AMBIGUOUS', 'SOURCE_UNAVAILABLE']

class Budget(Typed):
    maximum_events: int = Field(default=20, ge=0, le=1000)
    maximum_per_category: int = Field(default=10, ge=0, le=1000)
    neighborhood_seconds: int = Field(default=120, ge=0, le=86400)

class ContextEntry(Typed):
    event_id: str
    retrieval_reasons: tuple[Relevance, ...] = Field(min_length=1)
    relevance_basis: tuple[str, ...] = Field(min_length=1)
    nonmembership_reasons: tuple[Nonmembership, ...] = Field(min_length=1)
    edge_ids: tuple[str, ...]
    pair_scores: dict[str, int]
    ranking_components: dict[str, int]
    identity_uncertainty: tuple[str, ...]
    temporal_uncertainty: tuple[str, ...]
    clock_scope: TimeEvidence
    identity_basis: tuple[Node, ...]
    provenance: tuple[RawReference, ...] = Field(min_length=1)
    strengthening_requirements: tuple[str, ...]
    bridge_evidence: tuple[dict, ...] = ()

class Envelope(Typed):
    context_envelope_id: str
    case_id: str
    case_revision: int
    core_event_ids: tuple[str, ...]
    contextual_event_ids: tuple[str, ...]
    contextual_entities: tuple[Node, ...]
    contextual_edges: tuple[Edge, ...]
    entries: tuple[ContextEntry, ...]
    deferred_event_ids: tuple[str, ...]
    budget: Budget
    selection_policy_version: Literal['investigation/5.1.0'] = VERSION
    implementation_sha256: str
    snapshot_binding: Snapshot
    provenance: tuple[RawReference, ...]

class NextEvidence(Typed):
    next_evidence_id: str
    case_id: str
    evidence_category: str
    reason: str
    related_hypothesis_ids: tuple[str, ...]
    existing_contextual_candidates: tuple[str, ...]
    retrieval_target: tuple[str, ...]
    expected_resolution: str
    availability_status: State
    provenance: tuple[RawReference, ...]
    snapshot_binding: Snapshot
    derivation: Literal['investigation/5.1.0'] = VERSION

class ClaimNode(Typed):
    node_id: str
    node_type: Literal['CLAIM', 'HYPOTHESIS', 'OBSERVATION', 'EVIDENCE_REQUIREMENT', 'ASSUMPTION', 'UNKNOWN']
    predicate: str
    origin: Origin = 'DETERMINISTIC'
    evidence_ids: tuple[str, ...] = ()
    provenance: tuple[RawReference, ...] = Field(min_length=1)

class ClaimEdge(Typed):
    edge_id: str
    source: str
    target: str
    relation: Literal['SUPPORTED_BY', 'PARTIALLY_SUPPORTED_BY', 'WEAKENED_BY', 'CONTRADICTED_BY',
        'REQUIRES', 'MISSING', 'DERIVED_FROM', 'ASSUMES']
    provenance: tuple[RawReference, ...] = Field(min_length=1)

class ClaimGraph(Typed):
    case_id: str
    snapshot_binding: Snapshot
    nodes: tuple[ClaimNode, ...]
    edges: tuple[ClaimEdge, ...]
    derivation: Literal['investigation/5.1.0'] = VERSION

class BrokerResponse(Typed):
    state: State
    reference: str
    snapshot_id: str
    material: tuple[dict, ...] = ()
    reason: str = ''
