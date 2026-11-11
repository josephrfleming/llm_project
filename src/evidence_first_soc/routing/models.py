"""Replayable deterministic routing contracts; scores are not probabilities."""
from enum import Enum
from typing import Literal
from pydantic import Field, AwareDatetime
from evidence_first_soc.ir import Typed, Event, RawReference, Derivation

class EvaluationState(str, Enum):
    MATCH = 'MATCH'
    NO_MATCH = 'NO_MATCH'
    INDETERMINATE_MISSING_FIELD = 'INDETERMINATE_MISSING_FIELD'
    UNSUPPORTED_RULE = 'UNSUPPORTED_RULE'
    MALFORMED_INPUT = 'MALFORMED_INPUT'

class RoutingState(str, Enum):
    IGNORE = 'IGNORE'
    RETAIN = 'RETAIN'
    INVESTIGATE = 'INVESTIGATE'
    INSUFFICIENT_EVIDENCE = 'INSUFFICIENT_EVIDENCE'

class Diagnostic(Typed):
    code: Literal['UNSUPPORTED_RULE', 'MALFORMED_RULE']
    message: str

class RuleReference(Typed):
    rule_id: str
    title: str
    source_path: str
    sha256: str
    rule_version: str | None = None
    parser_version: str
    implementation_version: str
    implementation_sha256: str
    binding_sha256: str
    binding_version: str
    ruleset_snapshot: str = ''
    status: Literal['SUPPORTED', 'UNSUPPORTED', 'MALFORMED']
    diagnostic: Diagnostic | None = None

class Evaluation(Typed):
    rule: RuleReference
    state: EvaluationState
    source_event_ids: list[str]
    required_fields: list[str] = Field(default_factory=list)
    unavailable_fields: list[str] = Field(default_factory=list)
    malformed_fields: list[str] = Field(default_factory=list)
    reason: str

class Signal(Typed):
    signal_id: str
    kind: str
    value: str
    weight: int
    source_event_ids: list[str]
    derivation_rule: str
    derivation_version: str
    derivation_sha256: str
    time_start: AwareDatetime | None = None
    time_end: AwareDatetime | None = None
    count: int | None = None
    population: int | None = None

class Component(Typed):
    name: str
    score: int
    signal_ids: list[str]

class Candidate(Typed):
    candidate_id: str
    source_event_ids: list[str]
    related_entity_ids: list[str]
    signal_components: list[Component]
    signals: list[Signal]
    deterministic_rule_matches: list[Signal]
    sigma_matches: list[Evaluation]
    rule_evaluations: list[Evaluation]
    temporal_relationships: list[Signal]
    rarity_signals: list[Signal]
    routing_decision: RoutingState
    routing_reasons: list[str]
    priority: int
    evidence_quality: Literal['COMPLETE', 'PARTIAL']
    uncertainty: list[str]
    provenance: list[RawReference]
    derivation: Derivation
    policy_version: str
    policy_sha256: str
    ruleset_snapshot: str
    binding_version: str
    input_snapshot: str
    created_at: AwareDatetime

class RoutingPolicy(Typed):
    version: str = 'fixture-policy/2.0.0'
    window_seconds: int = Field(default=60, ge=0, le=86400)
    minimum_history: int = Field(default=20, ge=2)
    rare_max_count: int = Field(default=1, ge=0)
    repeated_count: int = Field(default=3, ge=2)
    investigate_threshold: int = Field(default=5, ge=1)
    rule_weight: int = Field(default=5, ge=0)
    relation_weight: int = Field(default=2, ge=0)
    rarity_weight: int = Field(default=1, ge=0)
    severity_weight: int = Field(default=5, ge=0)
    disagreement_weight: int = Field(default=3, ge=0)
    max_events: int = Field(default=1000, ge=1, le=10000)

class RoutingRun(Typed):
    run_id: str
    implementation_version: str
    policy: RoutingPolicy
    policy_sha256: str
    binding_version: str
    rules: list[RuleReference]
    input_snapshot: str
    events: list[Event]
    history: list[Event]
    candidates: list[Candidate]
    metrics: dict[str, int | float | dict[str, int]]
