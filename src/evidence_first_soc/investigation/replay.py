"""Replay an immutable historical investigation against its original graph and case."""
from . import investigate
from .models import Envelope
from evidence_first_soc.model_eval.packet import canonical


def bundle(envelope, suggestions, claims, validation):
    return dict(envelope=envelope.model_dump(mode='json'), next_evidence=[s.model_dump(mode='json') for s in suggestions],
        claims=claims.model_dump(mode='json'), validation=validation)


def replay(saved, graph, case, hypotheses, store):
    envelope = Envelope.model_validate(saved['envelope'])
    if envelope.snapshot_binding != graph.snapshot or envelope.case_id != case.case_id:
        raise ValueError('historical investigation snapshot mismatch')
    # V1 interactive selection is not populated; requested-context API uses select() explicitly.
    if any('ANALYST_REQUESTED_CONTEXT' in x.retrieval_reasons for x in envelope.entries):
        raise ValueError('analyst context replay requires explicit selection request; not a V1 investigation bundle')
    actual = bundle(*investigate(graph, case, hypotheses, store, budget=envelope.budget))
    if canonical(actual) != canonical(saved):
        raise ValueError('investigation replay mismatch: evidence, policy, or implementation changed')
    return actual
