from itertools import combinations
from typing import Literal
from pydantic import Field
from evidence_first_soc.ir import Typed, Derivation, ObservationStatus, Influence
from evidence_first_soc.provenance import stable_id

class Edge(Typed):
    edge_id: str
    source_event: str
    target_event: str
    relationship_type: Literal["same_host", "same_process", "parent_process", "process_network_connection", "same_user", "temporal_nearby"]
    supporting_event_ids: list[str] = Field(min_length=2, max_length=2)
    derivation: Derivation
    observation_status: Literal[ObservationStatus.DERIVED_DETERMINISTIC] = ObservationStatus.DERIVED_DETERMINISTIC
    influenceability: Influence

def correlate(events, window_seconds=60):
    if window_seconds < 0:
        raise ValueError("negative temporal window")
    if len({e.event_id for e in events}) != len(events):
        raise ValueError("duplicate event IDs")
    edges = []
    for a, b in combinations(sorted(events, key=lambda e: e.event_id), 2):
        left = {(x.kind, x.key) for x in a.entities}
        shared = left & {(x.kind, x.key) for x in b.entities}
        kinds = {kind for kind, _ in shared}
        relationships = [(a, b, "same_" + kind) for kind in ("host", "process", "user") if kind in kinds]
        if "process" in kinds and {a.event_type, b.event_type} == {"process_creation", "network_connection"}:
            process, network = (a, b) if a.event_type == "process_creation" else (b, a)
            relationships.append((process, network, "process_network_connection"))
        if "host" in kinds:
            for parent, child in ((a, b), (b, a)):
                p, c = parent.facts.get("process_guid"), child.facts.get("parent_process_guid")
                if p and c and p.value == c.value and parent.event_type == "process_creation" and child.event_type == "process_creation":
                    relationships.append((parent, child, "parent_process"))
        if a.sensor == b.sensor and a.timestamp and b.timestamp and abs((a.timestamp - b.timestamp).total_seconds()) <= window_seconds:
            relationships.append((a, b, "temporal_nearby"))
        for source, target, relation in relationships:
            edge_id = stable_id("edge", source.event_id, target.event_id, relation, str(window_seconds))
            supporting = [source.event_id, target.event_id]
            tainted = any(f.influenceability == Influence.ATTACKER_INFLUENCEABLE for e in (source, target) for f in e.facts.values())
            edges.append(Edge(edge_id=edge_id, source_event=source.event_id, target_event=target.event_id, relationship_type=relation, supporting_event_ids=supporting, influenceability=Influence.ATTACKER_INFLUENCEABLE if tainted else Influence.UNKNOWN, derivation=Derivation(source_event_ids=supporting, transformation=f"correlate.{relation}.window={window_seconds}", output_id=edge_id, timestamp=max(a.raw_reference.ingest_timestamp, b.raw_reference.ingest_timestamp))))
    return edges
