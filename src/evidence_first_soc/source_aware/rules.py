"""Source-aware fixture contracts V1. Scope gates precede required-field checks."""
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Literal
from evidence_first_soc.ir import Typed,Event
from evidence_first_soc.routing.sigma import load_rules,leaves,evaluate as predicate_evaluate
from evidence_first_soc.routing.bindings import read_field,BINDING_VERSION
from evidence_first_soc.zeek_native.layer import Observation

VERSION='source-aware-applicability/1.0.0'
PINNED={
 '5b41b770-e7d6-4e86-ae28-c261dba0f301':'27b78b9792835af3de674be5fa3a51da0246885d35731e6683848298fc11095f',
 '5b41b770-e7d6-4e86-ae28-c261dba0f302':'6e269ea53b8df58ed6ec4bd00637c2a128c2bb0fe906c2a69dabe893c5b83a3d',
 '5b41b770-e7d6-4e86-ae28-c261dba0f303':'bbe3f32830547b2ca7ed6fe7949c53d1d8f8daf28be53f6f10ce4d33932e0452',
 '5b41b770-e7d6-4e86-ae28-c261dba0f304':'02380407e133bac6229faf1c7ccb37e14d48fc86542c710e6eb921d7d39ddf38',
}
NATIVE_TYPES={'connection_summary':'network_connection','dns_transaction':'dns',
 'tls_handshake_observation':'tls_handshake_observation','http_transaction':'http_transaction',
 'file_analysis_observation':'file_analysis_observation','quic_protocol_observation':'quic_protocol_observation',
 'partial_source_observation':'partial_source_observation','unsupported_source_record':'unsupported_source_record'}

class State(str,Enum):
    APPLICABLE='APPLICABLE'
    LOGSOURCE='NOT_APPLICABLE_LOGSOURCE'
    EVENT_TYPE='NOT_APPLICABLE_EVENT_TYPE'
    SENSOR='NOT_APPLICABLE_SENSOR'
    MISSING='APPLICABLE_BUT_MISSING_REQUIRED_FIELD'
    UNSUPPORTED='UNSUPPORTED_RULE_SEMANTICS'
    MALFORMED='MALFORMED_RULE'

class Contract(Typed):
    version: str=VERSION
    rule_id: str
    rule_sha256: str
    status: Literal['SUPPORTED','UNSUPPORTED_RULE_SEMANTICS','MALFORMED_RULE']
    sources: tuple[str,...]=('sysmon','wazuh')
    sensor_ids: tuple[str,...]=()  # Empty is explicitly any sensor within mapped logsource.
    logsource: str='Windows endpoint event mappings (Sysmon or Wazuh Windows envelope)'
    event_types: tuple[str,...]=()
    required_fields: tuple[str,...]=()
    optional_fields: tuple[str,...]=()
    operators: tuple[str,...]=('AND','OR','NOT','equals','contains','startswith','endswith')
    mapping_version: str=BINDING_VERSION
    missing_semantics: str='Check scope first; applicable missing required evidence stays indeterminate; malformed values remain MALFORMED_INPUT'
    scope_basis: str='Explicit successor fixture scope; original category-only YAML and historical evaluations unchanged'

class Result(Typed):
    version: str=VERSION
    rule_id: str
    event_id: str
    applicability: State
    reason: str
    missing_fields: tuple[str,...]=()
    malformed_fields: tuple[str,...]=()
    predicate_state: Literal['MATCH','NO_MATCH','MALFORMED_INPUT']|None=None
    predicate_evaluated: bool=False
    evidence_ids: tuple[str,...]=()


def contracts(rules):
    byid={r.reference.rule_id:r for r in rules}; result={}
    for r in rules:
        ref=r.reference; fields=(); types=()
        status='MALFORMED_RULE' if ref.status=='MALFORMED' else 'UNSUPPORTED_RULE_SEMANTICS'
        if ref.status=='SUPPORTED' and PINNED.get(ref.rule_id)==ref.sha256:
            base=byid.get(r.correlation['rules'][0]) if r.correlation else r
            if base and base.reference.status=='SUPPORTED' and PINNED.get(base.reference.rule_id)==base.reference.sha256:
                status='SUPPORTED'; types=(base.category,)
                fields=tuple(sorted({x.field for x in leaves(base.tree)}|({'Computer','timestamp'} if r.correlation else set())))
        result[ref.rule_id]=Contract(rule_id=ref.rule_id,rule_sha256=ref.sha256,status=status,
            event_types=types,required_fields=fields,
            operators=('event_count','group_by:Computer','trailing_inclusive_window','gte') if r.correlation else Contract.model_fields['operators'].default)
    return result


def applicability(contract,event: Event, native: Observation|None=None):
    def result(state,reason,**kw):
        return Result(rule_id=contract.rule_id,event_id=event.event_id,applicability=state,reason=reason,**kw)
    if contract.status!='SUPPORTED': return result(State(contract.status),'contract cannot be evaluated')
    kind=event.event_type
    if native is not None:
        # No free-form type override: bind the native record to the historical raw locator.
        ref=event.raw_reference
        if event.source!='zeek' or native.raw.sha256!=ref.sha256 or native.raw.byte_offset!=ref.byte_offset or native.raw.byte_length!=ref.byte_length or Path(ref.source_file).name!=native.raw.source_file:
            raise ValueError('native/historical source binding mismatch')
        kind=NATIVE_TYPES[native.observation_type]
    if kind not in contract.event_types: return result(State.EVENT_TYPE,'event type outside explicit contract')
    if event.source not in contract.sources: return result(State.LOGSOURCE,'source adapter outside explicit logsource contract')
    if contract.sensor_ids and event.sensor not in contract.sensor_ids: return result(State.SENSOR,'sensor outside explicit allowlist')
    missing=[]; malformed=[]
    for field in contract.required_fields:
        state=('MISSING' if event.timestamp is None else 'PRESENT') if field=='timestamp' else read_field(event,field)[0]
        if state=='MISSING': missing.append(field)
        elif state=='MALFORMED': malformed.append(field)
    if missing: return result(State.MISSING,'applicable contract requires unavailable evidence',missing_fields=tuple(missing),malformed_fields=tuple(malformed))
    return result(State.APPLICABLE,'source and event contract applies',malformed_fields=tuple(malformed))


def evaluate_batch(rules,events,*,native=None,contract_index=None):
    """Bounded same-batch predicate evaluation. Does not bypass routing capacity."""
    if not events or len(events)>10000: raise ValueError('applicability batch requires 1..10000 events')
    native=native or {}; cs=contract_index or contracts(rules)
    out={e.event_id:{} for e in events}; byid={e.event_id:e for e in events}
    if len(byid)!=len(events): raise ValueError('duplicate event IDs')
    for r in sorted(rules,key=lambda r:bool(r.correlation)):
        for e in events:
            a=applicability(cs[r.reference.rule_id],e,native.get(e.event_id))
            if a.applicability==State.APPLICABLE:
                if a.malformed_fields:
                    a=a.model_copy(update=dict(predicate_state='MALFORMED_INPUT'))
                elif not r.correlation:
                    ev=predicate_evaluate(r,e)
                    a=a.model_copy(update=dict(predicate_state=ev.state.value,predicate_evaluated=True,evidence_ids=(e.event_id,)))
                else:
                    base_id=r.correlation['rules'][0]; base=out[e.event_id][base_id]
                    if base.applicability!=State.APPLICABLE or base.predicate_state!='MATCH':
                        a=a.model_copy(update=dict(predicate_state=base.predicate_state,
                            predicate_evaluated=base.predicate_evaluated,reason='base predicate did not match'))
                    else:
                        members=[]; unresolved=[]; malformed_members=[]
                        for peer in events:
                            if peer.sensor!=e.sensor or peer.source!=e.source: continue
                            p=out[peer.event_id][base_id]
                            if p.applicability not in (State.APPLICABLE,State.MISSING): continue
                            if p.predicate_state=='NO_MATCH': continue
                            if peer.timestamp and not 0 <= (e.timestamp-peer.timestamp).total_seconds() <= r.correlation['seconds']: continue
                            hs,hv=read_field(peer,'Computer'); _,host=read_field(e,'Computer')
                            if hs=='PRESENT' and hv!=host: continue
                            if p.malformed_fields or hs=='MALFORMED':
                                malformed_members.append(peer.event_id)
                            elif p.applicability==State.MISSING or hs!='PRESENT' or peer.timestamp is None:
                                unresolved.append(peer.event_id)
                            else: members.append(peer.event_id)
                        if malformed_members:
                            a=a.model_copy(update=dict(predicate_state='MALFORMED_INPUT',malformed_fields=('correlation_member_evidence',),
                                evidence_ids=tuple(sorted(members+unresolved+malformed_members))))
                        elif unresolved:
                            a=a.model_copy(update=dict(applicability=State.MISSING,reason='applicable correlation members have incomplete evidence',
                                missing_fields=('correlation_member_evidence',),evidence_ids=tuple(sorted(members+unresolved))))
                        else:
                            a=a.model_copy(update=dict(predicate_state='MATCH' if len(members)>=r.correlation['condition']['gte'] else 'NO_MATCH',
                                predicate_evaluated=True,evidence_ids=tuple(sorted(members))))
            out[e.event_id][r.reference.rule_id]=a
    return {eid:tuple(values.values()) for eid,values in out.items()}
