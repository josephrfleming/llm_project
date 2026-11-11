"""Historical graph construction facade.

Phase 7 changes core membership, not the Phase-3 graph semantics. Execute the
byte-preserved builder so historical snapshot and edge IDs remain reproducible.
Phase-7 direct-anchor relations and policy/code binding are added by policies.bind.
"""
from evidence_first_soc.correlation.historical_v3.builder import (
    VERSION, IDENTITY_VERSION, GROUP_VERSION, HARD, SOFT, canonical,
    implementation_hash, value, extension, refs,
)
from evidence_first_soc.correlation.historical_v3.builder import build as _historical_build
from evidence_first_soc.correlation.historical_v3.models import TimeEvidence as _HistoricalTime
from .models import Graph


def build(events, candidates=(), *, store, time_evidence=None):
    from .construction import build as construct
    return construct(events, candidates, store=store, time_evidence=time_evidence)
