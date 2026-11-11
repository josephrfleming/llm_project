from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field, AwareDatetime, model_validator

VERSION = "0.1.0"

def now() -> datetime:
    return datetime.now(timezone.utc)

class Typed(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

class ObservationStatus(str, Enum):
    OBSERVED = "OBSERVED"
    DERIVED_DETERMINISTIC = "DERIVED_DETERMINISTIC"
    MODEL_INFERENCE = "MODEL_INFERENCE"
    EXTERNAL_KNOWLEDGE = "EXTERNAL_KNOWLEDGE"
    ANALYST_ASSERTION = "ANALYST_ASSERTION"

class Influence(str, Enum):
    ATTACKER_INFLUENCEABLE = "ATTACKER_INFLUENCEABLE"
    UNKNOWN = "UNKNOWN"

class Fact(Typed):
    value: Any = None
    status: ObservationStatus = ObservationStatus.OBSERVED
    influenceability: Influence = Influence.UNKNOWN
    source_path: str
    unknown_reason: str | None = None

class RawReference(Typed):
    raw_record_id: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    source: Literal["suricata", "zeek", "sysmon", "wazuh", "snort"]
    sensor: str
    source_file: str
    source_event_identity: str | None = None
    ingest_timestamp: AwareDatetime
    parser_version: str = VERSION
    normalizer_version: str = VERSION
    byte_offset: int = Field(ge=0)
    byte_length: int = Field(gt=0)

class Derivation(Typed):
    source_event_ids: list[str] = Field(min_length=1)
    transformation: str
    version: str = VERSION
    output_id: str
    timestamp: AwareDatetime

class Entity(Typed):
    kind: Literal["host", "process", "user", "ip", "domain", "file"]
    key: str

class Event(Typed):
    event_id: str
    timestamp: AwareDatetime | None
    source: str
    sensor: str
    event_type: Literal["process_creation", "network_connection", "dns", "authentication", "alert", "file", "unknown"]
    entities: list[Entity] = Field(default_factory=list)
    relations: list[str] = Field(default_factory=list)
    observation_status: ObservationStatus = ObservationStatus.OBSERVED
    provenance: Derivation
    attacker_influenceability: dict[str, Influence] = Field(default_factory=dict)
    parser_confidence: float = Field(ge=0, le=1)
    derivation: list[Derivation] = Field(default_factory=list)
    raw_reference: RawReference
    facts: dict[str, Fact]
    uncertainty: list[str] = Field(default_factory=list)
    original_fields: dict[str, Any]

    @model_validator(mode="after")
    def binding(self):
        if self.raw_reference.raw_record_id not in self.provenance.source_event_ids:
            raise ValueError("normalization must cite raw evidence")
        if self.provenance.output_id != self.event_id:
            raise ValueError("provenance output mismatch")
        for key, fact in self.facts.items():
            if self.attacker_influenceability.get(key) != fact.influenceability:
                raise ValueError("fact taint mismatch")
        return self
