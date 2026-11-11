"""Read-only Phase-4 boundary. No model invocation or mutation method exists."""
from typing import Literal
from .models import Node, Edge, Hypothesis, Case, EvidenceLink
from evidence_first_soc.ir import Typed
from evidence_first_soc.routing.models import Candidate

class CaseContext(Typed):
    case_summary: Case
    nodes: tuple[Node,...]
    relationships: tuple[Edge,...]
    candidate_reasons: tuple[Candidate,...]
    active_hypotheses: tuple[Hypothesis,...]
    missing_evidence: tuple[str,...]

class Proposal(Typed):
    proposal_type: Literal['PROPOSED_SEMANTIC_CLAIM','PROPOSED_HYPOTHESIS','PROPOSED_EVIDENCE_QUERY']
    statement: str
    evidence_ids: tuple[str,...]
    assumptions: tuple[str,...]
    epistemic_status: Literal['PROPOSAL'] = 'PROPOSAL'

class ProposalBatch(Typed):
    proposals: tuple[Proposal,...]

def context(graph,case,hypotheses):
    hs=tuple(h for h in hypotheses if h.case_id==case.case_id and h.case_revision==case.case_revision and h.status!='REJECTED' and h.created_from_snapshot==case.created_from_snapshot)
    ids=set(case.member_event_ids)|set(case.entity_ids)|set(case.candidate_ids)
    return CaseContext(case_summary=case,nodes=tuple(n for n in graph.nodes if n.node_id in ids),
        relationships=tuple(e for e in graph.edges if e.edge_id in case.internal_edge_ids),
        candidate_reasons=tuple(c for c in graph.candidates if c.candidate_id in case.candidate_ids),active_hypotheses=hs,
        missing_evidence=tuple(sorted({m for h in hs for m in h.missing_expected_evidence})))
