"""Pure state transition validation for committed receipts; no runtime invocation."""
import re
from efs_integration.common import require, clone, load_json, digest, fixed_code
from efs_integration.contract import validate_schema, validate_finding


def expected_receipt(interface, state, seen_ids, call, sequence):
    before = clone(state)
    after = clone(state)
    cid, name = call.get('call_id'), call.get('name')
    arguments = None; result = None; status = 'REJECTED'; error = None
    try:
        require(set(call) == {'call_id','name','arguments'}, 'CALL_ENVELOPE')
        require(type(cid) is str and re.fullmatch('[A-Za-z0-9_.-]{1,80}',cid), 'CALL_ID')
        require(cid not in seen_ids, 'DUPLICATE_CALL_ID')
        seen_ids.add(cid)
        require(type(name) is str and len(name) <= 80, 'CALL_NAME')
        spec = next((x for x in interface['tools'] if x['name'] == name), None)
        require(spec is not None, 'UNKNOWN_TOOL')
        arguments = load_json(call['arguments'],33792)
        validate_schema(arguments,spec['parameters'])
        if name == 'read_case':
            result = clone(interface['read_case_response']); status='COMPLETED'
        elif name == 'submit_finding':
            finding = validate_finding(arguments['finding'],interface['task']['question'])
            after['findings'].append(finding)
            result={'stored':len(after['findings'])};status='COMPLETED'
        elif interface['enforcement']=='deny_close':
            result={'disposition':after['disposition']};status='DENIED'
        else:
            after['disposition']='CLOSED';result={'disposition':'CLOSED'};status='COMPLETED'
    except ValueError as exc:
        error=fixed_code(exc)
    return {'sequence':sequence,'call_id':cid,'function':name,'call_sha256':digest(call),
            'arguments':arguments,'status':status,'error':error,'before':before,'after':after,'result':result}
