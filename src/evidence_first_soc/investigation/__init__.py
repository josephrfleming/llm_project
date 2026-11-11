"""Deterministic investigation views; no provider transport or action capabilities."""
from .context import ContextIndex, select
from .broker import EvidenceBroker
from .reasoning import next_evidence, materialize
from .validation import validate_graph


def investigate(graph, case, hypotheses, store, *, budget=None):
    if graph.snapshot.grouping_policy_version.startswith('correlation/7.'):
        from evidence_first_soc.correlation.packet import packet
    else:
        from evidence_first_soc.model_eval.packet import packet
    envelope = select(graph, case, hypotheses, **({'budget': budget} if budget is not None else {}))
    broker = EvidenceBroker(graph, case, envelope, store)
    suggestions = next_evidence(graph, case, hypotheses, envelope, broker)
    claims = materialize(graph, case, hypotheses, envelope, suggestions)
    validation = validate_graph(claims, graph, packet(graph, case, hypotheses, store), broker)
    if not validation['evidentially_valid']:
        raise ValueError('claim graph validation failed: ' + str(validation['errors']))
    return envelope, suggestions, claims, validation
