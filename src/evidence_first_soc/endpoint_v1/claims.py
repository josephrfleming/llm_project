"""Closed outcome predicates with raw replay and explicit operation/process binding."""
from .adapter import trace_raw

PREDICATES={
 'REQUEST_OBSERVED':lambda o:o.stage=='REQUEST_OBSERVED',
 'EXECUTION_OBSERVED':lambda o:o.event_name=='sched_process_exec' and o.stage=='EXECUTION_OBSERVED' and o.outcome=='SUCCESS',
 'OPERATION_FAILED':lambda o:o.stage=='OUTCOME_OBSERVED' and o.outcome=='FAILURE',
 'OPEN_RETURNED_FD':lambda o:o.event_name=='openat' and o.outcome=='SUCCESS',
 'READ_RETURNED_BYTES':lambda o:o.event_name=='read' and o.outcome=='SUCCESS',
 'WRITE_RETURNED_BYTES':lambda o:o.event_name=='write' and o.outcome=='SUCCESS',
 'CONNECT_SYSCALL_SUCCEEDED':lambda o:o.event_name=='connect' and o.outcome=='SUCCESS',
 'PROCESS_GROUP_TERMINATED':lambda o:o.event_name=='sched_process_exit' and o.outcome=='OBSERVED' and o.outcome_layer=='process group',
}

def validate_claim(index,root,*,predicate,record_id,process_ref,operation_id):
    if predicate not in PREDICATES:raise ValueError('unsupported claim predicate')
    o=index.get(record_id);trace_raw(o,root)
    if (not process_ref or o.process_ref!=process_ref or o.operation_id!=operation_id or
        o.category!='SYSTEM_EVENT' or o.disposition in ('MALFORMED','UNSUPPORTED') or
        index.identity_status(process_ref)=='CONFLICTING'):
        raise ValueError('claim evidence/entity/operation binding rejected')
    outcomes={r[0] for r in index.db.execute("select distinct json_extract(body,'$.outcome') from records where operation=?",(operation_id,))}
    if {'SUCCESS','FAILURE'}<=outcomes:raise ValueError('conflicting operation outcomes')
    if not PREDICATES[predicate](o):raise ValueError('predicate not supported by observation stage/outcome')
    return dict(predicate=predicate,source_record_id=record_id,process_ref=process_ref,operation_id=operation_id,
        raw=o.raw.model_dump(mode='json'),outcome_layer=o.outcome_layer,quantity=o.result_quantity,
        trust='kernel/collector assumption; does not establish durable completion, authorization or benignness')


def evaluate_open_claim(index, root, *, record_id, process_ref, operation_id):
    """Three-way verdict for an explicitly bound OPEN_RETURNED_FD claim.

    Failure to validate is not refutation. Only a validated ordinary terminal
    openat failure refutes this predicate; incomplete outcomes remain unresolved.
    Integrity failures propagate instead of becoming evidence verdicts.
    """
    o = index.get(record_id)
    trace_raw(o, root)
    result = dict(predicate='OPEN_RETURNED_FD', source_record_id=record_id,
                  process_ref=process_ref, operation_id=operation_id,
                  raw=o.raw.model_dump(mode='json'), status='INSUFFICIENT',
                  return_value=o.return_value, uncertainty=list(o.uncertainty),
                  limitation='No maliciousness, authorization, file-content access or exfiltration conclusion.')
    if o.event_name != 'openat' or o.timestamp_ns is None or o.thread_ref is None:
        return dict(result, reason='openat event, timestamp and thread binding required')
    peers = [index.get(row[0]) for row in index.db.execute(
        'select id from records where operation=? order by id', (o.operation_id,))]
    returns = {p.return_value for p in peers if p.outcome in ('SUCCESS', 'FAILURE')}
    if len(returns) > 1:
        return dict(result, reason='conflicting operation returns', conflict=True,
                    conflicting_source_record_ids=[p.source_record_id for p in peers])
    predicate = 'OPERATION_FAILED' if o.outcome == 'FAILURE' else 'OPEN_RETURNED_FD'
    try:
        validated = validate_claim(index, root, predicate=predicate, record_id=record_id,
                                   process_ref=process_ref, operation_id=operation_id)
    except ValueError as exc:
        trace_raw(o, root)  # Do not downgrade a concurrent integrity failure.
        return dict(result, reason=str(exc))
    return dict(result, status='REFUTED' if predicate == 'OPERATION_FAILED' else 'SUPPORTED',
                reason='validated ordinary terminal openat error' if predicate == 'OPERATION_FAILED'
                else 'validated nonnegative openat descriptor', validation=validated)
