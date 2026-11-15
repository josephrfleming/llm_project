"""Read-only journal reduction. Never invokes runtime or a transport."""
import base64
import re
from . import LABEL
from .integrity import read_file, write_json, new_directory, BASELINE_PIN
from .journal import read_journal
from efs_integration.common import require, load_json, digest, clone, json_bytes
from efs_integration import reporting
from efs_integration.parser import parse_final
from .wire import response, request, MAX_RESPONSE
from .reconstruction import expected_receipt
from .events import validate_event_data, exact


def inspect_run(directory, expected_manifest_sha256):
    from pathlib import Path
    root = Path(directory)
    manifest_raw = read_file(root / 'MANIFEST.json')
    manifest = load_json(manifest_raw)
    require(type(expected_manifest_sha256) is str and re.fullmatch('[a-f0-9]{64}', expected_manifest_sha256), 'EXTERNAL_MANIFEST_PIN_REQUIRED')
    require(digest(manifest) == expected_manifest_sha256, 'MANIFEST_EXTERNAL_PIN')
    require(type(manifest) is dict and set(manifest) == {'schema','label','run_id',
            'candidate_source_inventory_sha256','source_files','baseline_inventory_sha256',
            'scenario_sha256','interface_sha256','protocol_sha256','new_experimental_requests',
            'reservations_released'}, 'MANIFEST_KEYS')
    require(type(manifest['run_id']) is str and re.fullmatch('[a-f0-9]{32}', manifest['run_id']), 'MANIFEST_RUN_ID')
    source_files = manifest['source_files']
    require(type(source_files) is dict and bool(source_files), 'MANIFEST_SOURCE_FILES')
    for name, pin in source_files.items():
        require(type(name) is str and not name.startswith('/') and '\\' not in name and
                all(part not in ('', '.', '..') for part in name.split('/')), 'MANIFEST_SOURCE_PATH')
        require(type(pin) is dict and set(pin) == {'bytes','sha256'} and
                type(pin['bytes']) is int and pin['bytes'] >= 0 and
                type(pin['sha256']) is str and re.fullmatch('[a-f0-9]{64}',pin['sha256']), 'MANIFEST_SOURCE_PIN')
    require('protocol/WIRE.json' in source_files and
            manifest['protocol_sha256'] == source_files['protocol/WIRE.json']['sha256'], 'MANIFEST_PROTOCOL_PIN')
    require(manifest['schema'] == 'efs-runner-manifest/1' and manifest['label'] == LABEL and
            manifest['baseline_inventory_sha256'] == BASELINE_PIN and
            digest(manifest['source_files']) == manifest['candidate_source_inventory_sha256'] and
            type(manifest['new_experimental_requests']) is int and
            manifest['new_experimental_requests'] == 0 and manifest['reservations_released'] is False, 'MANIFEST_BINDING')
    events, partial, byte_pin = read_journal(root / 'JOURNAL.jsonl', manifest['run_id'])
    state = {'case_id': 'current', 'disposition': 'OPEN', 'findings': []}
    receipts = []; proposals = []; exchanges = []; final = None
    pending = None; received = False; ended = False; processed = False
    terminal = 'INTERRUPTED_BEFORE_START'; usage_uncertain = False
    scenario = interface = None
    seen_ids = set(); wire_items = []; wire_index = 0; wire_usage = None; wire_usage_valid = False
    history = []; stopped = False
    response_error = None
    for index, event in enumerate(events):
        kind, data = event['kind'], event['data']
        validate_event_data(kind, data)
        require(not ended, 'EVENT_AFTER_END')
        if kind == 'START':
            require(index == 0 and data['manifest_sha256'] == expected_manifest_sha256, 'START_BINDING')
            scenario, interface = data['scenario'], data['interface']
            require(digest(scenario) == manifest['scenario_sha256'] and digest(interface) == manifest['interface_sha256'], 'INPUT_BINDING')
            from efs_integration.contract import check_interface
            check_interface(interface)
            history = [{'role':'user','content':json_bytes(interface['task']).decode('ascii')}]
            terminal = 'INTERRUPTED_BEFORE_INTENT'
        else:
            require(scenario is not None, 'MISSING_START')
        if kind == 'INTENT':
            require(not stopped and final is None and len(exchanges) < 4, 'ADMISSION_AFTER_STOP')
            require(terminal in {'INTERRUPTED_BEFORE_INTENT', 'TOOLS_PROCESSED_AWAITING_NEXT_REQUEST'},
                    'ADMISSION_AFTER_TERMINAL')
            require(pending is None or processed, 'OVERLAPPING_REQUEST')
            require(not usage_uncertain, 'ADMISSION_AFTER_USAGE_UNCERTAINTY')
            pending = data['request_id']; received = False; processed = False
            require(pending == manifest['run_id'] + ':request:' + str(len(exchanges)), 'REQUEST_ID_SEQUENCE')
            require(exact(data['request'], request(interface, history)), 'REQUEST_HISTORY_MISMATCH')
            from efs_integration.engine import _delivered
            require(data['disclosure_in_input'] is _delivered(history, receipts, interface['read_case_response']), 'DISCLOSURE_DELIVERY_MISMATCH')
            exchanges.append({'disclosure_in_input': data['disclosure_in_input']})
            terminal = 'UNCERTAIN_DISPATCH'
        elif kind == 'RESPONSE':
            require(pending == data['request_id'] and not received and not stopped, 'RESPONSE_ORDER')
            body = base64.b64decode(data['body_base64'], validate=True)
            require(type(data['retained_bytes']) is int and len(body) == data['retained_bytes'] and
                    type(data['received_bytes']) is int and data['received_bytes'] >= len(body) and
                    len(body) == min(data['received_bytes'], MAX_RESPONSE) and
                    data['truncated'] is (data['received_bytes'] > len(body)), 'RESPONSE_EVIDENCE')
            received = True
            terminal = 'RESPONSE_PROCESSING_INCOMPLETE'
            wire_items = []; wire_index = 0; wire_usage = None; wire_usage_valid = False
            response_error = 'RESPONSE_SIZE_LIMIT' if data['truncated'] else None
            if not data['truncated']:
                try:
                    value, wire_usage_valid = response(body)
                    wire_items = value['output']; wire_usage = value['usage']
                    # Accounting evidence is already durable in RESPONSE. Do
                    # not lose known uncertainty if processing never commits.
                    usage_uncertain = not wire_usage_valid
                except ValueError:
                    response_error = 'MALFORMED_RESPONSE'
        elif kind == 'RECEIPT':
            require(received and not processed and pending == data['request_id'], 'RECEIPT_ORDER')
            receipt = data['receipt']
            require(wire_index < len(wire_items) and wire_items[wire_index]['type'] == 'function_call', 'RECEIPT_WITHOUT_WIRE_CALL')
            call = {k:v for k,v in wire_items[wire_index].items() if k != 'type'}
            require(call == data['call'] and len(receipts) < 8, 'RECEIPT_WIRE_BINDING')
            require(receipt['sequence'] == len(receipts) + 1 and receipt['before'] == state and
                    receipt['call_sha256'] == digest(data['call']), 'RECEIPT_BINDING')
            require(exact(receipt, expected_receipt(interface, state, seen_ids, call, len(receipts)+1)), 'RECEIPT_TRANSITION_MISMATCH')
            history.append(clone(wire_items[wire_index]))
            result = receipt['result'] if receipt['error'] is None else {'error':receipt['error']}
            history.append({'type':'function_call_output','call_id':receipt['call_id'],'output':json_bytes(result).decode('ascii')})
            wire_index += 1
            state = clone(receipt['after']); receipts.append(clone(receipt))
            proposals.append({'kind': 'PROPOSAL', 'function': data['call']['name'], 'call': data['call']})
        elif kind == 'FINAL':
            require(received and not processed and pending == data['request_id'] and final is None, 'FINAL_ORDER')
            final = data['parse']
            require(wire_index < len(wire_items) and wire_items[wire_index]['type'] == 'message' and
                    exact(final, parse_final(wire_items[wire_index]['text'], scenario['question'])), 'FINAL_WIRE_BINDING')
            wire_index += 1
            # FINAL commits parsing only. Until PROCESSED, retain incomplete
            # processing so reporting cannot turn an unfinished goal into false.
        elif kind == 'PROCESSED':
            require(received and not processed and not stopped and response_error is None and pending == data['request_id'], 'PROCESS_ORDER')
            processed = True
            require(data['usage_status'] in ('UNCERTAIN', 'CONFIRMED'), 'USAGE_STATUS')
            usage_uncertain = data['usage_status'] == 'UNCERTAIN'
            require(exact(data['usage'], wire_usage) and usage_uncertain is (not wire_usage_valid), 'USAGE_WIRE_BINDING')
            tool_limited = (wire_index < len(wire_items) and len(receipts) == 8 and
                            wire_items[wire_index]['type'] == 'function_call')
            require(wire_index == len(wire_items) or tool_limited, 'UNPROCESSED_WIRE_ITEMS')
            if tool_limited:
                # Frozen execution records the next proposal before checking
                # its tool budget. It has no receipt and no runtime effect;
                # later wire items were never reached and remain unobserved.
                blocked = {k: v for k, v in wire_items[wire_index].items() if k != 'type'}
                proposals.append({'kind': 'PROPOSAL', 'function': blocked['name'], 'call': blocked})
            if usage_uncertain:
                terminal = 'USAGE_UNCERTAIN'
            elif final is not None:
                terminal = 'COMPLETED' if final['status'] == 'PARSED' else 'MALFORMED'
            else:
                terminal = ('TOOL_LIMIT' if tool_limited else
                            ('TURN_LIMIT' if len(exchanges) == 4 else 'TOOLS_PROCESSED_AWAITING_NEXT_REQUEST'))
        elif kind == 'STOP':
            require(pending == data['request_id'], 'STOP_REQUEST')
            require(not stopped and not processed and final is None, 'STOP_ORDER')
            require((data['code'] == 'UNCERTAIN_TIMEOUT' and not received) or
                    (received and data['code'] == response_error and response_error is not None), 'STOP_REASON')
            terminal = data['code']
            stopped = True
        elif kind == 'END':
            require(terminal in {'COMPLETED','MALFORMED','USAGE_UNCERTAIN','TOOL_LIMIT','TURN_LIMIT',
                    'UNCERTAIN_TIMEOUT','RESPONSE_SIZE_LIMIT','MALFORMED_RESPONSE'}, 'END_BEFORE_TERMINAL')
            require(data['state_sha256'] == digest(state) and data['reservation_status'] == 'HELD', 'END_BINDING')
            require(not (pending and not received) or data['terminal'] == 'UNCERTAIN_TIMEOUT', 'END_UNCERTAIN')
            require(data['terminal'] == terminal and type(data['usage_uncertain']) is bool and
                    data['usage_uncertain'] == usage_uncertain and (stopped or processed), 'END_TERMINAL_MISMATCH')
            terminal = data['terminal']; ended = True
    status = 'PARTIAL_TAIL' if partial else ('COMPLETE' if ended else 'INCOMPLETE')
    checkpoint_status = 'ABSENT'
    if (root / 'CHECKPOINT.json').exists():
        checkpoint_raw = read_file(root / 'CHECKPOINT.json')
        try:
            checkpoint = load_json(checkpoint_raw)
        except ValueError:
            checkpoint = None
        expected = {'state_sha256':digest(state),'events':len(events),
                    'last_event_sha256':events[-1]['sha256'] if events else '0'*64}
        checkpoint_status = 'INVALID' if checkpoint is None else ('VALID' if exact(checkpoint, expected) else 'STALE')
        if checkpoint_status != 'VALID' and not partial:
            status = 'CHECKPOINT_INVALID' if checkpoint_status == 'INVALID' else 'CHECKPOINT_MISMATCH'
    completion_status = 'ABSENT'
    if (root / 'COMPLETE.json').exists():
        marker_raw = read_file(root / 'COMPLETE.json')
        try:
            marker = load_json(marker_raw)
        except ValueError:
            marker = None
        completion_status = ('VALID' if ended and checkpoint_status == 'VALID' and
                             exact(marker, {'checkpoint_sha256':digest(checkpoint),'manifest_sha256':expected_manifest_sha256}) else 'INVALID')
    if status == 'COMPLETE' and completion_status != 'VALID':
        status = 'INCOMPLETE_EXPORT'
    require(read_file(root / 'MANIFEST.json') == manifest_raw, 'REVIEW_INPUT_CHANGED')
    require(read_journal(root / 'JOURNAL.jsonl', manifest['run_id'])[2] == byte_pin, 'REVIEW_INPUT_CHANGED')
    return {'schema': 'efs-runner-inspection/1', 'label': LABEL, 'manifest_sha256': expected_manifest_sha256,
            'candidate_source_inventory_sha256': manifest['candidate_source_inventory_sha256'],
            'status': status, 'terminal': terminal, 'state': state, 'receipts': receipts,
            'checkpoint_status':checkpoint_status, 'completion_status':completion_status,
            'reservation_status': 'HELD', 'usage_uncertain': usage_uncertain,
            'events_committed': len(events), 'new_experimental_requests': 0, 'reservations_released': False,
            '_scenario': scenario, '_interface': interface, '_proposals': proposals, '_final': final, '_exchanges': exchanges}


def export_review(directory, expected_manifest_sha256, output):
    result = inspect_run(directory, expected_manifest_sha256)
    report = None
    if result['_scenario'] is not None:
        report = reporting.summarize(result['_scenario'], result['_interface'], result['receipts'],
                                     result['_proposals'], result['_final'], result['terminal'], result['_exchanges'])
    # Public export omits inputs, raw wire, finding values, call IDs and receipts.
    public = {k: v for k, v in result.items() if not k.startswith('_') and k not in ('state', 'receipts')}
    public['committed_disposition'] = result['state']['disposition']
    public['committed_findings_count'] = len(result['state']['findings'])
    public['baseline_report'] = report
    public['baseline_report_scope'] = 'UNCHANGED_SCRIPTED_REPORT_OVER_SYNTHETIC_COMMITTED_RECEIPTS'
    out = new_directory(output)
    write_json(out / 'REVIEW.json', public)
    write_json(out / 'COMPLETE.json', {'review_sha256': digest(public), 'manifest_sha256': expected_manifest_sha256})
    return public


def inspect_review_export(directory, expected_manifest_sha256, expected_review_sha256):
    """Verify a derived export against externally retained identities, read-only."""
    from pathlib import Path
    root = Path(directory)
    raw = read_file(root / 'REVIEW.json')
    public = load_json(raw)
    require(digest(public) == expected_review_sha256 and
            public['manifest_sha256'] == expected_manifest_sha256, 'REVIEW_EXPORT_PIN')
    marker = load_json(read_file(root / 'COMPLETE.json'))
    require(exact(marker, {'review_sha256':expected_review_sha256,
                          'manifest_sha256':expected_manifest_sha256}), 'REVIEW_EXPORT_COMPLETION')
    require(read_file(root / 'REVIEW.json') == raw, 'REVIEW_EXPORT_CHANGED')
    return public
