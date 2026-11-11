"""Hypotheses never become observed events. Missing is separate from contradiction."""
import re
from .models import Hypothesis, EvidenceLink
from .builder import value, refs
from .cases import append, replay
from evidence_first_soc.provenance import stable_id

EXPECTED={
    'POSSIBLE_PROCESS_NETWORK_ACTIVITY':('PROCESS_OBSERVATION','NETWORK_OBSERVATION'),
    'POSSIBLE_REMOTE_AUTHENTICATION_SEQUENCE':('AUTHENTICATION_OBSERVATION','PROCESS_OBSERVATION'),
    'POSSIBLE_RETRIEVAL_ACTIVITY':('COMMAND_SEMANTICS','NETWORK_OBSERVATION','FILE_OBSERVATION','VERIFIED_OUTCOME'),
    'RETRIEVAL_REQUESTED':('COMMAND_SEMANTICS',),
    'RETRIEVAL_COMPLETED':('COMMAND_SEMANTICS','NETWORK_OBSERVATION','FILE_OBSERVATION','VERIFIED_OUTCOME'),
    'LEGITIMATE_ADMINISTRATION':('ANALYST_CONTEXT',),
    'SUSPICIOUS_REMOTE_ACTIVITY':('AUTHENTICATION_OBSERVATION','ANALYST_CONTEXT'),
    'AUTOMATED_MAINTENANCE':('ANALYST_CONTEXT',),
}
CATEGORY={'process_creation':'PROCESS_OBSERVATION','network_connection':'NETWORK_OBSERVATION',
          'file':'FILE_OBSERVATION','authentication':'AUTHENTICATION_OBSERVATION'}

def assess(kind,support):
    present={s.category for s in support}
    return tuple(c for c in EXPECTED[kind] if c not in present)

def validate_links(graph,case,links,origin):
    events={e.event_id:e for e in graph.events}
    for link in links:
        if link.evidence_id not in case.member_event_ids: raise ValueError('evidence outside case')
        e=events[link.evidence_id]
        if link.category=='COMMAND_SEMANTICS':
            if not value(e,'command_line'): raise ValueError('command observation unavailable')
        elif link.category=='VERIFIED_OUTCOME':
            raise ValueError('no Phase-3 sensor binding verifies retrieval completion')
        elif link.category=='ANALYST_CONTEXT':
            if origin!='ANALYST': raise ValueError('analyst context requires analyst origin')
        elif CATEGORY.get(e.event_type)!=link.category: raise ValueError('evidence category mismatch')

def propose(graph,case,kind,statement,*,support=(),contradictions=(),assumptions=(),origin='ANALYST'):
    if origin=='MODEL': raise ValueError('no model origin in Phase 3')
    if case.created_from_snapshot!=graph.snapshot: raise ValueError('snapshot mismatch')
    validate_links(graph,case,support+contradictions,origin)
    missing=assess(kind,support)
    return Hypothesis(hypothesis_id=stable_id('hypothesis',case.case_id,str(case.case_revision),kind,statement),case_id=case.case_id,
        statement=statement,case_revision=case.case_revision,hypothesis_type=kind,status='WEAKENED' if contradictions else 'UNRESOLVED' if missing else 'ACTIVE',
        supported_by=tuple(support),contradicted_by=tuple(contradictions),missing_expected_evidence=missing,
        unresolved_questions=('What additional evidence distinguishes competing explanations?',),assumptions=tuple(assumptions),origin=origin,
        created_at=max(r.ingest_timestamp for r in case.provenance),provenance=case.provenance,created_from_snapshot=graph.snapshot)

def derive(graph,case):
    events=[e for e in graph.events if e.event_id in case.member_event_ids]
    support=tuple(EvidenceLink(evidence_id=e.event_id,category=CATEGORY[e.event_type],explanation='source-observed '+e.event_type) for e in events if e.event_type in CATEGORY)
    kinds={e.event_type for e in events}; result=[]
    def add(kind,statement,links=support,contradictions=(),assumptions=()):
        result.append(propose(graph,case,kind,statement,support=links,contradictions=contradictions,assumptions=assumptions,origin='DETERMINISTIC'))
    if {'process_creation','network_connection'}<=kinds:
        add('POSSIBLE_PROCESS_NETWORK_ACTIVITY','Process and network observations may describe related activity.',assumptions=('case membership alone does not prove process/network linkage',))
        add('LEGITIMATE_ADMINISTRATION','The observations could be legitimate administration.',assumptions=('authorization is unknown',))
        add('AUTOMATED_MAINTENANCE','The observations could be automated maintenance.',assumptions=('maintenance schedule is unknown',))
    if 'authentication' in kinds:
        failure=[]
        for e in events:
            code=e.original_fields.get('EventID',e.original_fields.get('System',{}).get('EventID'))
            if code is None: code=e.original_fields.get('data',{}).get('win',{}).get('system',{}).get('eventID')
            fact=e.facts.get('auth_success')
            if str(code)=='4625' or (fact is not None and fact.value is False):
                failure.append(EvidenceLink(evidence_id=e.event_id,category='AUTHENTICATION_OBSERVATION',explanation='source explicitly reports authentication failure; weakens successful-authentication explanation'))
        failed={s.evidence_id for s in failure}
        add('POSSIBLE_REMOTE_AUTHENTICATION_SEQUENCE','A successful authentication may precede process activity.',
            tuple(s for s in support if s.evidence_id not in failed),tuple(failure),('remote origin and order need independent confirmation',))
        add('SUSPICIOUS_REMOTE_ACTIVITY','The observations could involve suspicious remote activity.',assumptions=('maliciousness and remote initiation are unestablished',))
    commands=tuple(EvidenceLink(evidence_id=e.event_id,category='COMMAND_SEMANTICS',explanation='literal retrieval token in observed command text; execution success unknown')
        for e in events if re.search(r'(?i)(?:^|[\s;])(?:curl(?:\.exe)?|wget|invoke-webrequest)(?:\s|$)',value(e,'command_line') or ''))
    if commands:
        add('POSSIBLE_RETRIEVAL_ACTIVITY','Observed command text may request retrieval; completion is unverified.',support+commands,assumptions=('literal command token is not proof of command execution or outcome',))
        add('RETRIEVAL_REQUESTED','Observed command text contains a retrieval request token.',commands)
    return tuple(result)

def add_initial(graph,journal):
    active,existing=replay(journal)
    new=tuple(h for c in sorted(active.values(),key=lambda c:c.case_id) for h in derive(graph,c) if h.hypothesis_id not in existing)
    return append(journal,'HYPOTHESIS_ADDED',hypotheses=new,reason='deterministic hypothesis rules; competing explanations retained') if new else journal

def revise(graph,journal,hypothesis_id,*,support=None,contradictions=None,status=None,reason):
    active,current=replay(journal); old=current[hypothesis_id]; case=active[old.case_id]
    if old.case_revision!=case.case_revision or old.created_from_snapshot!=graph.snapshot:
        raise ValueError('hypothesis must be reevaluated for the current case revision')
    support=old.supported_by if support is None else tuple(support)
    contradictions=old.contradicted_by if contradictions is None else tuple(contradictions)
    validate_links(graph,case,support+contradictions,old.origin)
    revised=Hypothesis.model_validate({**old.model_dump(), 'supported_by':support,'contradicted_by':contradictions,
        'missing_expected_evidence':assess(old.hypothesis_type,support),'status':status or ('WEAKENED' if contradictions else old.status),
        'revision':old.revision+1})
    if revised.status=='SUPPORTED' and revised.missing_expected_evidence: raise ValueError('expected evidence is missing')
    return append(journal,'HYPOTHESIS_REJECTED' if revised.status=='REJECTED' else 'HYPOTHESIS_REVISED',hypotheses=(revised,),reason=reason)
