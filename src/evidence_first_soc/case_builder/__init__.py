import networkx as nx
from evidence_first_soc.correlation import correlate, Edge
from evidence_first_soc.ir import Typed, Event
from evidence_first_soc.provenance import stable_id

class Case(Typed):
    case_id: str
    events: list[Event]
    edges: list[Edge]

    def graph(self) -> nx.MultiDiGraph:
        graph = nx.MultiDiGraph(case_id=self.case_id)
        for event in self.events:
            graph.add_node(event.event_id, event=event.model_dump(mode="json"))
        for edge in self.edges:
            graph.add_edge(edge.source_event, edge.target_event, key=edge.edge_id, **edge.model_dump(mode="json"))
        return graph

def build_case(events, window_seconds=60):
    events = sorted(events, key=lambda e: e.event_id)
    return Case(case_id=stable_id("case", *(e.event_id for e in events), str(window_seconds)), events=events, edges=correlate(events, window_seconds))
