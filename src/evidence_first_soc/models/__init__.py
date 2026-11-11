"""Vendor-neutral future routing contract. No providers or calls."""
from enum import Enum
from typing import Protocol
from evidence_first_soc.case_builder import Case
from evidence_first_soc.claims import Claim

class Route(str, Enum):
    DETERMINISTIC = "deterministic"
    LOCAL_SMALL = "local_small"
    FRONTIER = "frontier"

class ModelRouter(Protocol):
    def route(self, case: Case) -> Route: ...
    def reason(self, case: Case, route: Route) -> list[Claim]: ...

class DisabledModelRouter:
    def route(self, case: Case) -> Route:
        return Route.DETERMINISTIC

    def reason(self, case: Case, route: Route) -> list[Claim]:
        raise NotImplementedError("model reasoning is outside Phase 1")
