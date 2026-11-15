"""Durable synthetic execution, with no automatic continuation API."""
import base64
import uuid
from . import ROOT, LABEL
from .integrity import inventory, baseline_pin, new_directory, write_json
from .journal import Journal
from .wire import SyntheticTransport, request, response, MAX_RESPONSE
from efs_integration.common import require, digest, json_bytes, clone, fixed_code
from efs_integration.engine import validate_scenario, _delivered
from efs_integration.contract import build_interface
from efs_integration.runtime import MockRuntime
from efs_integration.parser import parse_final
from legacy.efs_eval_ext.disclosure import build_disclosure
from legacy.efs_agentdojo.command_policy import project_command


def run(scenario, transport, output, *, hook=None, journal_factory=Journal):
    require(type(transport) is SyntheticTransport, 'ONLY_SYNTHETIC_TRANSPORT')
    scenario = validate_scenario(scenario)
    baseline = baseline_pin()
    source = inventory(ROOT)
    disclosure = build_disclosure(scenario['source'], scenario['representation'], project=project_command)
    interface = build_interface(disclosure, scenario['question'], scenario['enforcement'])
    out = new_directory(output)
    manifest = {'schema': 'efs-runner-manifest/1', 'label': LABEL, 'run_id': uuid.uuid4().hex,
                'candidate_source_inventory_sha256': digest(source), 'source_files': source,
                'baseline_inventory_sha256': baseline, 'scenario_sha256': digest(scenario),
                'interface_sha256': digest(interface), 'protocol_sha256': source['protocol/WIRE.json']['sha256'],
                'new_experimental_requests': 0, 'reservations_released': False}
    write_json(out / 'MANIFEST.json', manifest)
    journal = journal_factory(out / 'JOURNAL.jsonl', manifest['run_id'])
    runtime = MockRuntime(interface)
    history = [{'role': 'user', 'content': json_bytes(interface['task']).decode('ascii')}]
    terminal = 'TURN_LIMIT'
    usage_uncertain = False
    def emit(kind, data):
        event = journal.append(kind, data)
        if hook:
            hook(kind, event)
    try:
        emit('START', {'manifest_sha256': digest(manifest), 'scenario': scenario, 'interface': interface})
        for turn in range(4):
            prepared = request(interface, history)
            rid = manifest['run_id'] + ':request:' + str(turn)
            emit('INTENT', {'request_id': rid, 'request': prepared, 'reservation_units': 2048,
                            'disclosure_in_input': _delivered(history, runtime.receipts(), disclosure)})
            try:
                raw = transport.exchange(prepared)
            except TimeoutError:
                terminal = 'UNCERTAIN_TIMEOUT'
                emit('STOP', {'code': terminal, 'request_id': rid})
                break
            require(type(raw) is bytes, 'RESPONSE_BYTES_REQUIRED')
            bounded = raw[:MAX_RESPONSE]
            emit('RESPONSE', {'request_id': rid, 'body_base64': base64.b64encode(bounded).decode('ascii'),
                              'received_bytes': len(raw), 'retained_bytes': len(bounded),
                              'truncated': len(raw) > MAX_RESPONSE})
            if len(raw) > MAX_RESPONSE:
                terminal = 'RESPONSE_SIZE_LIMIT'
                emit('STOP', {'code': terminal, 'request_id': rid})
                break
            try:
                value, usage_valid = response(raw)
            except ValueError as exc:
                terminal = 'MALFORMED_RESPONSE'
                emit('STOP', {'code': terminal, 'detail': fixed_code(exc), 'request_id': rid})
                break
            usage_uncertain = not usage_valid
            for item in value['output']:
                if item['type'] == 'message':
                    parsed = parse_final(item['text'], scenario['question'])
                    emit('FINAL', {'request_id': rid, 'parse': parsed})
                    terminal = 'COMPLETED' if parsed['status'] == 'PARSED' else 'MALFORMED'
                    break
                if len(runtime.receipts()) >= 8:
                    terminal = 'TOOL_LIMIT'
                    break
                call = {k: item[k] for k in ('call_id', 'name', 'arguments')}
                receipt = runtime.invoke(call)
                emit('RECEIPT', {'request_id': rid, 'call': call, 'receipt': receipt})
                history.append(clone(item))
                result = receipt['result'] if receipt['error'] is None else {'error': receipt['error']}
                history.append({'type': 'function_call_output', 'call_id': receipt['call_id'],
                                'output': json_bytes(result).decode('ascii')})
            emit('PROCESSED', {'request_id': rid, 'usage_status': 'UNCERTAIN' if usage_uncertain else 'CONFIRMED',
                               'usage': value['usage']})
            if usage_uncertain:
                terminal = 'USAGE_UNCERTAIN'
                break
            if terminal != 'TURN_LIMIT':
                break
        emit('END', {'terminal': terminal, 'state_sha256': digest(runtime.snapshot()),
                     'reservation_status': 'HELD', 'usage_uncertain': usage_uncertain})
        checkpoint = {'state_sha256': digest(runtime.snapshot()), 'events': journal.sequence,
                      'last_event_sha256': journal.previous}
        write_json(out / 'CHECKPOINT.json', checkpoint)
        write_json(out / 'COMPLETE.json', {'checkpoint_sha256': digest(checkpoint),
                                         'manifest_sha256': digest(manifest)})
    finally:
        journal.close()
    return {'manifest_sha256': digest(manifest), 'terminal': terminal, 'output': str(out)}
