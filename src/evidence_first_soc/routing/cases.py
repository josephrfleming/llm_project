"""Reversible candidate handoff without changing the Phase-1 Case contract."""
from evidence_first_soc.case_builder import Case, build_case
from evidence_first_soc.ir import Typed
from evidence_first_soc.provenance import stable_id
from .models import Candidate, RoutingState

class CandidateCase(Typed):
    case_id: str
    candidate_ids: list[str]
    candidates: list[Candidate]
    case: Case
    grouping_policy: str = 'one-investigate-candidate/1.0.0'


def build_candidate_cases(run):
    events = {e.event_id:e for e in run.events + run.history}
    return [CandidateCase(case_id=stable_id('candidate_case',c.candidate_id),candidate_ids=[c.candidate_id],candidates=[c],
        case=build_case([events[i] for i in c.source_event_ids],run.policy.window_seconds))
        for c in run.candidates if c.routing_decision == RoutingState.INVESTIGATE]
