"""Explicit tuple/time proposals. No exact shared ID or incident membership."""
from decimal import Decimal
import ipaddress
from typing import Literal
from pydantic import Field
from evidence_first_soc.ir import Typed
from .adapter import trace_raw
from evidence_first_soc.zeek_native.layer import trace_raw as zeek_trace

class LinkAssumptions(Typed):
    endpoint_sensor: str
    endpoint_capture: str
    zeek_sensor: str
    zeek_capture: str
    network_namespace: str
    placement: Literal['SAME_NETWORK_NAMESPACE_NO_NAT']
    transport: Literal['tcp','udp']
    transport_basis: str = Field(min_length=1)
    zeek_clock_error_ns: int = Field(ge=0)
    max_clock_error_ns: int = Field(default=1_000_000_000,ge=0,le=5_000_000_000)


def propose(endpoint_observations,zeek,assumptions,*,endpoint_raw_root,zeek_raw_root,max_candidates=100):
    """socket_accept local=Zeek responder, remote=Zeek originator.

    This event does not supply transport or netns. Declared scope/transport are
    exposed assumptions, never silently added to the source event.
    """
    if not 1<=max_candidates<=1000:raise ValueError('candidate budget')
    common=dict(kind='ENDPOINT_ZEEK_JOIN_PROPOSAL',exact_shared_source_id=False,incident_membership=[],
        assumptions=assumptions.model_dump(mode='json'),zeek_record_id=zeek.source_record_id)
    zeek_trace(zeek,zeek_raw_root)
    insufficient=[];matches=[];scanned=0
    facts=zeek.original_fields
    valid_zeek=(zeek.raw.family=='conn' and zeek.raw.scope.sensor==assumptions.zeek_sensor and
        zeek.raw.scope.capture==assumptions.zeek_capture and facts.get('proto')==assumptions.transport and
        zeek.timestamp_numeric is not None and len(zeek.endpoints)==2 and
        all(e.port is not None for e in zeek.endpoints) and type(facts.get('duration')) in (int,float) and facts['duration']>=0)
    if not valid_zeek:return dict(**common,status='INSUFFICIENT_LINKAGE_EVIDENCE',candidates=[],reasons=['ZEEK_TUPLE_TIME_PLACEMENT_OR_PROTOCOL_UNAVAILABLE'])
    begin=int(Decimal(zeek.timestamp_numeric)*10**9);end=begin+int(Decimal(str(facts['duration']))*10**9)
    for o in endpoint_observations:
        scanned+=1
        if scanned>max_candidates:
            return dict(**common,status='INSUFFICIENT_LINKAGE_EVIDENCE',candidates=matches,reasons=['CANDIDATE_BUDGET_EXCEEDED'],deferred=True)
        trace_raw(o,endpoint_raw_root)
        s=o.raw.scope; sock=o.socket_reference
        if (o.event_name!='socket_accept' or o.disposition in ('MALFORMED','UNSUPPORTED') or o.outcome=='CONFLICTING' or not o.process_ref or
            o.timestamp_ns is None or not sock or s.sensor!=assumptions.endpoint_sensor or s.capture!=assumptions.endpoint_capture or
            s.network_namespace!=assumptions.network_namespace or s.clock_error_ns is None):
            insufficient.append(o.source_record_id);continue
        error=s.clock_error_ns+assumptions.zeek_clock_error_ns
        if error>assumptions.max_clock_error_ns:insufficient.append(o.source_record_id);continue
        eps={e['role']:e for e in sock['endpoints']}
        if set(eps)!={'local','remote'} or any('address' not in e for e in eps.values()):insufficient.append(o.source_record_id);continue
        if any(ipaddress.ip_address(e['address']).is_link_local for e in eps.values()):
            insufficient.append(o.source_record_id);continue  # interface/zone binding is not provided
        ok=True
        for z in zeek.endpoints:
            e=eps['local' if z.role=='responder' else 'remote']
            if (e['address'],e['port'])!=(str(ipaddress.ip_address(z.address)),z.port):ok=False
        if ok and begin-error<=o.timestamp_ns<=end+error:
            matches.append(dict(process_ref=o.process_ref,endpoint_record_id=o.source_record_id,
                uncertainty=o.uncertainty,identity_basis=o.identity_basis,
                endpoint_raw=o.raw.model_dump(mode='json'),zeek_raw=zeek.raw.model_dump(mode='json'),
                relation='COMPATIBLE_TUPLE_TIME_UNDER_ASSUMPTIONS',outcome_evidence='socket state only; accept completion unavailable'))
    # Any unassessable candidate prevents declaring uniqueness/exclusion over the supplied universe.
    status='INSUFFICIENT_LINKAGE_EVIDENCE' if insufficient else 'AMBIGUOUS' if len(matches)>1 else 'UNIQUELY_COMPATIBLE_UNDER_DECLARED_ASSUMPTIONS' if matches else 'NO_COMPATIBLE_OBSERVED_CANDIDATE'
    return dict(**common,status=status,candidates=matches,insufficient_record_ids=insufficient,
        candidate_population=scanned,coverage='only supplied observed candidates; collection completeness not established')
