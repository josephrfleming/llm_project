"""Offline endpoint evidence successor; no collector, detector or case integration."""
from .adapter import Scope, Observation, read_records, normalize, trace_raw
from .views import ProcessIndex
from .claims import validate_claim

VERSION = 'endpoint-outcome-evidence/1.0.0'
