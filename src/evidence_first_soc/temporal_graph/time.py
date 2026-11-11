"""Offset is source clock minus UTC. Unknown cross-clock order stays unresolved."""
from .models import TimeEvidence

VERSION = 'temporal/3.0.0'

def compare(a: TimeEvidence, b: TimeEvidence):
    if a.observed_timestamp is None or b.observed_timestamp is None:
        return 'ORDER_UNRESOLVED'
    same = a.source_clock == b.source_clock
    if not same and (a.known_clock_offset is None or b.known_clock_offset is None):
        return 'ORDER_UNRESOLVED'
    def interval(t):
        center = t.observed_timestamp.timestamp() - (t.known_clock_offset or 0)
        margin = t.timestamp_precision / 2 + (0 if same else t.offset_uncertainty)
        return center-margin, center+margin
    al, ah = interval(a)
    bl, bh = interval(b)
    if ah < bl: return 'DEFINITELY_BEFORE'
    if al > bh: return 'DEFINITELY_AFTER'
    return 'POSSIBLY_OVERLAPPING'

def nearby(a, b, window=60):
    if compare(a,b) == 'ORDER_UNRESOLVED': return False
    return abs((a.observed_timestamp.timestamp()-(a.known_clock_offset or 0)) -
               (b.observed_timestamp.timestamp()-(b.known_clock_offset or 0))) <= window
