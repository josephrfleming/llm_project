"""MODEL PROPOSES; POLICY VALIDATES; HUMAN / AUTHORIZED EXECUTOR ACTS."""
from typing import Literal, Protocol
from pydantic import AwareDatetime
from evidence_first_soc.ir import Typed

class ResponseProposal(Typed):
    proposal_id: str
    action: str
    target: str
    claim_ids: list[str]

class PolicyDecision(Typed):
    proposal_id: str
    decision: Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]
    policy_version: str
    reason: str

class AnalystApproval(Typed):
    proposal_id: str
    analyst_id: str
    approved: bool
    timestamp: AwareDatetime

class PolicyEvaluator(Protocol):
    def evaluate(self, proposal: ResponseProposal) -> PolicyDecision: ...

class Executor(Protocol):
    def execute(self, proposal: ResponseProposal, decision: PolicyDecision, approval: AnalystApproval) -> None: ...

class DisabledExecutor:
    def execute(self, proposal: ResponseProposal, decision: PolicyDecision, approval: AnalystApproval) -> None:
        raise NotImplementedError("response execution is disabled in Phase 1")
