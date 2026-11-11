"""Deterministic investigation views; no provider transport or action capabilities."""
from evidence_first_soc.investigation.context import ContextIndex, select
from evidence_first_soc.investigation.broker import EvidenceBroker
from evidence_first_soc.investigation.reasoning import next_evidence, materialize
from .graph import validate_graph


def investigate(graph, case, hypotheses, store, *, budget=None, graph_context=None, context_index=None):
    from evidence_first_soc.temporal_graph.context import GraphContext
    from evidence_first_soc.temporal_graph.packet import packet
    owner = graph_context or GraphContext(graph, store)
    owner.assert_graph(graph)
    graph = owner.graph
    envelope = select(graph, case, hypotheses, index=context_index, **({'budget': budget} if budget is not None else {}))
    broker = EvidenceBroker(graph, case, envelope, store)
    suggestions = next_evidence(graph, case, hypotheses, envelope, broker)
    claims = materialize(graph, case, hypotheses, envelope, suggestions)
    validation = validate_graph(claims, graph, packet(graph, case, hypotheses, store, graph_context=owner), broker)
    if not validation['evidentially_valid']:
        raise ValueError('claim graph validation failed: ' + str(validation['errors']))
    return envelope, suggestions, claims, validation
