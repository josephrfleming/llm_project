"""Phase-3 contracts. Tuples keep historical collections immutable."""
from enum import Enum
from typing import Literal
from pydantic import Field, AwareDatetime, model_validator
from evidence_first_soc.ir import Typed, RawReference, Event
from evidence_first_soc.routing.models import Candidate

class NodeType(str, Enum):
    EVENT='EVENT'
    HOST='HOST'
    PROCESS='PROCESS'
    USER='USER'
    IP_ADDRESS='IP_ADDRESS'
    DOMAIN='DOMAIN'
    FILE='FILE'
    AUTH_SESSION='AUTH_SESSION'
    CANDIDATE='CANDIDATE'
    CASE='CASE'
    HYPOTHESIS='HYPOTHESIS'
    SENSOR='SENSOR'
    RAW_RECORD='RAW_RECORD'

Strength = Literal['EXACT','STRONG','WEAK','UNRESOLVED']
Hardness = Literal['HARD_OBSERVED_OR_DETERMINISTIC','SOFT_HEURISTIC_RELATION']
Relation = Literal['OBSERVED_ON','PROCESS_PARENT_OF','PROCESS_OPENED_CONNECTION',
    'PROCESS_CREATED_FILE','USER_AUTHENTICATED_TO_HOST','EVENT_FROM_SENSOR',
    'DERIVED_FROM','CANDIDATE_SUPPORTED_BY','TEMPORALLY_NEAR','POSSIBLY_SAME_SESSION',
    'SHARED_DESTINATION','SHARED_USER','SHARED_PROCESS_LINEAGE','POSSIBLY_RELATED',
    'SAME_PROCESS','SAME_HOST','CASE_CONTAINS','HYPOTHESIS_SUPPORTED_BY',
    'HYPOTHESIS_CONTRADICTED_BY']

class TimeEvidence(Typed):
    observed_timestamp: AwareDatetime | None
    source_clock: str
    ingest_timestamp: AwareDatetime
    known_clock_offset: float | None = Field(default=None, allow_inf_nan=False)
    offset_uncertainty: float = Field(default=0, ge=0, allow_inf_nan=False)
    timestamp_precision: float = Field(default=1, gt=0, allow_inf_nan=False)
    ordering_confidence: Strength = 'UNRESOLVED'
    provenance: tuple[RawReference, ...] = Field(min_length=1)
    assumptions: tuple[str, ...] = ()

class Node(Typed):
    node_id: str
    node_type: NodeType
    label: str
    identity_basis: str
    strength: Strength
    evidence: tuple[str, ...] = Field(min_length=1)
    derivation: str
    assumptions: tuple[str, ...] = ()
    provenance: tuple[RawReference, ...] = Field(min_length=1)
    epistemic_status: Literal['OBSERVATION','DERIVED_DETERMINISTIC','HYPOTHESIS']

    @model_validator(mode='after')
    def separate_hypotheses(self):
        if (self.node_type==NodeType.HYPOTHESIS) != (self.epistemic_status=='HYPOTHESIS'):
            raise ValueError('hypothesis node/status mismatch')
        if self.strength!='EXACT' and not self.assumptions:
            raise ValueError('non-exact identity requires assumptions')
        return self

class Edge(Typed):
    edge_id: str
    relation_type: Relation
    source_node: str
    target_node: str
    supporting_event_ids: tuple[str, ...] = Field(min_length=1)
    derivation: str
    derivation_version: str
    epistemic_status: Literal['OBSERVED','DERIVED_DETERMINISTIC','HEURISTIC','HYPOTHESIS']
    hardness: Hardness
    strength: Strength
    temporal_scope: tuple[TimeEvidence, ...] = Field(min_length=1)
    provenance: tuple[RawReference, ...] = Field(min_length=1)
    assumptions: tuple[str, ...] = ()
    weight: int = Field(ge=0)

    @model_validator(mode='after')
    def separate_soft(self):
        if self.hardness=='HARD_OBSERVED_OR_DETERMINISTIC' and (self.epistemic_status not in ('OBSERVED','DERIVED_DETERMINISTIC') or self.strength!='EXACT'):
            raise ValueError('hard relations must be exact observations or deterministic derivations')
        if self.hardness=='SOFT_HEURISTIC_RELATION' and self.epistemic_status not in ('HEURISTIC','HYPOTHESIS'):
            raise ValueError('soft relation cannot be an observation')
        return self

class Snapshot(Typed):
    snapshot_id: str
    raw_evidence_snapshot: str
    normalized_event_snapshot: str
    rule_snapshot: tuple[str, ...]
    routing_policy_version: tuple[str, ...]
    routing_policy_hashes: tuple[str, ...]
    graph_builder_version: str
    identity_policy_version: str
    temporal_policy_version: str
    grouping_policy_version: str
    implementation_sha256: str
    temporal_evidence_snapshot: str

class Graph(Typed):
    snapshot: Snapshot
    nodes: tuple[Node, ...]
    edges: tuple[Edge, ...]
    events: tuple[Event, ...]
    candidates: tuple[Candidate, ...]
    times: tuple[tuple[str, TimeEvidence], ...]
    indexes: dict[str, dict[str, tuple[str, ...]]]
    metrics: dict[str, int]

class Reason(Typed):
    event_id: str
    joined_from: str | None
    edge_ids: tuple[str, ...]
    score: int

class Case(Typed):
    case_id: str
    member_event_ids: tuple[str, ...]
    candidate_ids: tuple[str, ...]
    entity_ids: tuple[str, ...]
    internal_edge_ids: tuple[str, ...]
    external_candidate_edges: tuple[str, ...]
    grouping_reasons: tuple[Reason, ...]
    grouping_algorithm_version: str
    created_from_snapshot: Snapshot
    case_revision: int = Field(ge=1)
    provenance: tuple[RawReference, ...] = Field(min_length=1)
    excluded_edge_ids: tuple[str, ...] = ()
    grouping_override_reason: str | None = None

HypothesisType = Literal['POSSIBLE_PROCESS_NETWORK_ACTIVITY','POSSIBLE_REMOTE_AUTHENTICATION_SEQUENCE',
    'POSSIBLE_RETRIEVAL_ACTIVITY','RETRIEVAL_REQUESTED','RETRIEVAL_COMPLETED',
    'LEGITIMATE_ADMINISTRATION','SUSPICIOUS_REMOTE_ACTIVITY','AUTOMATED_MAINTENANCE']

class EvidenceLink(Typed):
    evidence_id: str
    category: Literal['COMMAND_SEMANTICS','PROCESS_OBSERVATION','NETWORK_OBSERVATION',
        'FILE_OBSERVATION','VERIFIED_OUTCOME','AUTHENTICATION_OBSERVATION','ANALYST_CONTEXT']
    explanation: str

class Hypothesis(Typed):
    hypothesis_id: str
    case_id: str
    statement: str
    case_revision: int = Field(ge=1)
    hypothesis_type: HypothesisType
    epistemic_status: Literal['HYPOTHESIS'] = 'HYPOTHESIS'
    status: Literal['ACTIVE','WEAKENED','REJECTED','SUPPORTED','UNRESOLVED'] = 'ACTIVE'
    supported_by: tuple[EvidenceLink, ...] = ()
    contradicted_by: tuple[EvidenceLink, ...] = ()
    missing_expected_evidence: tuple[str, ...] = ()
    unresolved_questions: tuple[str, ...] = ()
    assumptions: tuple[str, ...] = ()
    origin: Literal['DETERMINISTIC','ANALYST','MODEL'] = 'DETERMINISTIC'
    confidence_status: Literal['UNASSESSED','WEAK','MODERATE','STRONG'] = 'UNASSESSED'
    created_at: AwareDatetime
    revision: int = Field(default=1, ge=1)
    provenance: tuple[RawReference, ...] = Field(min_length=1)
    created_from_snapshot: Snapshot

class CaseEvent(Typed):
    change_id: str
    sequence: int = Field(ge=1)
    previous_hash: str
    event_type: Literal['CASE_CREATED','EVENT_ADDED','EVENT_REMOVED','CASE_MERGED','CASE_SPLIT',
        'CASE_RECOMPUTED','HYPOTHESIS_ADDED','HYPOTHESIS_REVISED','HYPOTHESIS_REJECTED']
    retired_case_ids: tuple[str, ...] = ()
    cases: tuple[Case, ...] = ()
    hypotheses: tuple[Hypothesis, ...] = ()
    reason: str

class Journal(Typed):
    events: tuple[CaseEvent, ...] = ()
