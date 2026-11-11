"""Regenerate the checked-in contracts after an intentional type change."""
import json
from pathlib import Path
from evidence_first_soc.ir import Event, RawReference
from evidence_first_soc.case_builder import Case
from evidence_first_soc.claims import Claim
from evidence_first_soc.policy import ResponseProposal, PolicyDecision, AnalystApproval

from evidence_first_soc.routing.models import Candidate, RoutingRun, RoutingPolicy
from evidence_first_soc.routing.cases import CandidateCase

from evidence_first_soc.temporal_graph.models import Graph, Case as TemporalCase, Hypothesis, Journal
from evidence_first_soc.temporal_graph.interface import CaseContext, ProposalBatch

MODELS = {
    "temporal_graph": Graph,
    "temporal_case": TemporalCase,
    "hypothesis": Hypothesis,
    "case_journal": Journal,
    "model_case_context": CaseContext,
    "model_proposals": ProposalBatch,
    "candidate": Candidate,
    "routing_run": RoutingRun,
    "routing_policy": RoutingPolicy,
    "candidate_case": CandidateCase,
    "security_event": Event,
    "raw_reference": RawReference,
    "case": Case,
    "claim": Claim,
    "response_proposal": ResponseProposal,
    "policy_decision": PolicyDecision,
    "analyst_approval": AnalystApproval,
}

if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1] / "schemas"
    for name, model in MODELS.items():
        (root / f"{name}.schema.json").write_text(json.dumps(model.model_json_schema(), indent=2) + "\n")
