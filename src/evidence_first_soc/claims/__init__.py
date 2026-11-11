"""Future claims contract; no model workflow."""
from typing import Literal
from pydantic import Field, model_validator
from evidence_first_soc.ir import Typed, ObservationStatus, Derivation

class EvidencePointer(Typed):
    event_id: str
    fact_key: str | None = None

class Claim(Typed):
    claim_id: str
    statement: str
    epistemic_status: ObservationStatus
    supported_by: list[EvidencePointer] = Field(default_factory=list)
    contradicted_by: list[EvidencePointer] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)
    derived_by: Derivation
    confidence: float | None = Field(default=None, ge=0, le=1)
    verification_status: Literal["UNVERIFIED", "VERIFIED", "REJECTED", "INCONCLUSIVE"] = "UNVERIFIED"

    @model_validator(mode="after")
    def output_binding(self):
        if self.derived_by.output_id != self.claim_id:
            raise ValueError("claim derivation output mismatch")
        return self
