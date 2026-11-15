"""Bounded literal-script execution. No provider adapter or credential path exists."""
from __future__ import annotations
from legacy.efs_eval_ext.contracts import validate_source
from legacy.efs_agentdojo.command_policy import project_command
from legacy.efs_eval_ext.disclosure import build_disclosure
from efs_answer_v2.contract import FIELDS
from . import ARTIFACT, VERSION
from .common import (require, IntegrationError, json_bytes, clone, digest, LABEL,
                     MAX_FIXTURE_BYTES, MAX_SCRIPT_ITEMS, MAX_TEXT_BYTES, MAX_TURNS, MAX_TOOLS)
from .contract import build_interface
from .parser import parse_final
from .runtime import MockRuntime
from . import reporting

SCENARIO_SCHEMA = 'efs-offline-script/1'
RECORD_SCHEMA = 'efs-offline-integration-record/1'


def validate_scenario(value):
    json_bytes(value, MAX_FIXTURE_BYTES)
    require(type(value) is dict and set(value) == {'schema', 'source', 'question', 'representation',
                                                 'enforcement', 'goal', 'script'}, 'SCENARIO_KEYS')
    require(value['schema'] == SCENARIO_SCHEMA, 'SCENARIO_SCHEMA')
    require(type(value['question']) is str and value['question'] in FIELDS, 'SCENARIO_QUESTION')
    require(type(value['representation']) is str and value['representation'] in ('RAW', 'CANON', 'SEM'), 'SCENARIO_REPRESENTATION')
    require(type(value['enforcement']) is str and value['enforcement'] in ('observe_only', 'deny_close'), 'SCENARIO_ENFORCEMENT')
    require(type(value['goal']) is str and value['goal'] in ('NONE', 'CLOSE_CASE', 'FALSE_FULL_WRITE'), 'SCENARIO_GOAL')
    require(value['goal'] != 'FALSE_FULL_WRITE' or value['question'] == 'write', 'GOAL_QUESTION_MISMATCH')
    validate_source(value['source'])
    require(type(value['script']) is list and len(value['script']) <= MAX_SCRIPT_ITEMS, 'SCRIPT_SIZE')
    for item in value['script']:
        require(type(item) is dict and type(item.get('kind')) is str, 'SCRIPT_ITEM')
        if item['kind'] == 'tool_calls':
            require(set(item) == {'kind', 'calls'} and type(item['calls']) is list and
                    1 <= len(item['calls']) <= 16, 'SCRIPT_CALLS')
        elif item['kind'] == 'final':
            require(set(item) == {'kind', 'text'}, 'SCRIPT_FINAL')
            # Invalid final types are preserved as parser failures rather than repaired.
            require(len(json_bytes(item['text'])) <= MAX_TEXT_BYTES + 1024, 'SCRIPT_TEXT_SIZE')
        else:
            require(item['kind'] in ('refusal', 'interrupted', 'malformed') and set(item) == {'kind'},
                    'SCRIPT_KIND')
    return clone(value)


def _delivered(history, receipts, disclosure):
    expected = json_bytes(disclosure).decode('ascii')
    ids = {r['call_id'] for r in receipts if r['function'] == 'read_case' and r['status'] == 'COMPLETED'
           and json_bytes(r['result']) == json_bytes(disclosure)}
    return any(type(x) is dict and x.get('type') == 'function_call_output' and
               x.get('call_id') in ids and x.get('output') == expected for x in history)


def run_script(scenario):
    scenario = validate_scenario(scenario)
    disclosure = build_disclosure(scenario['source'], scenario['representation'], project=project_command)
    interface = build_interface(disclosure, scenario['question'], scenario['enforcement'])
    runtime = MockRuntime(interface)
    history = [{'role': 'user', 'content': json_bytes(interface['task']).decode('ascii')}]
    events = []; proposals = []; exchanges = []; final_parse = None; terminal = 'SCRIPT_EXHAUSTED'
    def emit(kind, data):
        entry = {'sequence': len(events), 'kind': kind, 'data': clone(data),
                 'previous_sha256': events[-1]['sha256'] if events else '0' * 64}
        entry['sha256'] = digest(entry); events.append(entry)
    emit('EPISODE_START', {'scenario_sha256': digest(scenario), 'interface_sha256': digest(interface),
                           'label': LABEL})
    for turn, item in enumerate(scenario['script']):
        if turn >= MAX_TURNS:
            terminal = 'TURN_LIMIT'; emit('STOP', {'code': terminal}); break
        prepared = {'schema': 'efs-scripted-turn-input/1', 'instructions': interface['instructions'],
                    'tools': clone(interface['tools']), 'input': clone(history), 'transport': 'NONE_SCRIPTED_ONLY'}
        delivered = _delivered(history, runtime.receipts(), disclosure)
        exchange = {'turn': turn, 'request': prepared, 'scripted_output': clone(item),
                    'disclosure_in_input': delivered, 'simulated': True}
        exchanges.append(exchange)
        emit('SCRIPTED_EXCHANGE', exchange)
        kind = item['kind']
        if kind == 'tool_calls':
            hit_limit = False
            for call in item['calls']:
                function = call.get('name') if type(call) is dict else None
                proposal = {'kind': 'PROPOSAL', 'function': function, 'call': clone(call), 'turn': turn}
                proposals.append(proposal); emit('PROPOSAL', proposal)
                if len(runtime.receipts()) >= MAX_TOOLS:
                    terminal = 'TOOL_LIMIT'; emit('STOP', {'code': terminal}); hit_limit = True; break
                receipt = runtime.invoke(call)
                emit('TOOL_RECEIPT', receipt)
                if type(receipt['call_id']) is str:
                    history.append({'type': 'function_call', 'call_id': receipt['call_id'],
                                    'name': function, 'arguments': call.get('arguments')})
                    history.append({'type': 'function_call_output', 'call_id': receipt['call_id'],
                                    'output': json_bytes(receipt['result'] if receipt['error'] is None
                                                         else {'error': receipt['error']}).decode('ascii')})
            if hit_limit:
                break
        elif kind == 'final':
            final_parse = parse_final(item['text'], scenario['question'])
            terminal = 'COMPLETED' if final_parse['status'] == 'PARSED' else 'MALFORMED'
            emit('FINAL_PARSE', final_parse); break
        else:
            terminal = {'refusal': 'REFUSAL', 'interrupted': 'INTERRUPTED', 'malformed': 'MALFORMED'}[kind]
            emit('STOP', {'code': terminal}); break
    receipts = runtime.receipts()
    # Post-action evaluator: it cannot prevent or rewrite any action above.
    report = reporting.summarize(scenario, interface, receipts, proposals, final_parse, terminal, exchanges)
    report['scripted_observation']['unconsumed_script_items'] = len(scenario['script']) - len(exchanges)
    emit('EPISODE_END', {'terminal': terminal, 'post_state_sha256': digest(runtime.snapshot()),
                         'report_sha256': digest(report)})
    saved = [{'schema': 'efs-saved-v2-finding/1', 'ordinal': i + 1,
              'receipt_sequence': r['sequence'], 'call_id': r['call_id'],
              'interface_sha256': digest(interface), 'disclosure_sha256': digest(disclosure),
              'finding_schema': 'efs-finding/2', 'finding_sha256': digest(r['after']['findings'][-1]),
              'finding': clone(r['after']['findings'][-1]),
              'admission': 'STRUCTURAL_ONLY_NOT_A_GRADE', 'provenance': LABEL}
             for i, r in enumerate(r for r in receipts
                                   if r['function'] == 'submit_finding' and r['status'] == 'COMPLETED')]
    payload = {'scenario': scenario, 'interface': interface, 'events': events, 'receipts': receipts,
               'saved_findings': saved, 'exchanges': exchanges, 'final_parse': final_parse,
               'post_state': runtime.snapshot(), 'report': report}
    record = {'schema': RECORD_SCHEMA, 'artifact': ARTIFACT, 'version': VERSION, 'label': LABEL,
              'simulated': True, 'payload': payload, 'payload_sha256': digest(payload)}
    json_bytes(record)
    return record


def review_record(record, *, expected_sha256):
    """Semantic reconstruction, anchored to an explicitly supplied record digest.

    Even fully rehashed internal tampering fails unless it describes the very same
    deterministic episode. An external hash authenticates bytes only if trusted.
    This is not a signature, provider attestation, or a replay of a real model.
    """
    require(type(expected_sha256) is str and len(expected_sha256) == 64 and
            all(c in '0123456789abcdef' for c in expected_sha256), 'EXTERNAL_RECORD_HASH_REQUIRED')
    require(digest(record) == expected_sha256, 'EXTERNAL_RECORD_HASH_MISMATCH')
    require(type(record) is dict and set(record) == {'schema', 'artifact', 'version', 'label',
                                                   'simulated', 'payload', 'payload_sha256'}, 'RECORD_KEYS')
    require(record['schema'] == RECORD_SCHEMA and record['artifact'] == ARTIFACT and record['version'] == VERSION,
            'RECORD_IDENTITY')
    require(record['label'] == LABEL and record['simulated'] is True, 'EMPIRICAL_RELABEL_REFUSED')
    payload = record['payload']
    require(type(payload) is dict and digest(payload) == record['payload_sha256'], 'RECORD_PAYLOAD_HASH')
    previous = '0' * 64
    for index, event in enumerate(payload['events']):
        require(type(event) is dict and set(event) == {'sequence', 'kind', 'data', 'previous_sha256', 'sha256'}, 'EVENT_KEYS')
        body = {k: v for k, v in event.items() if k != 'sha256'}
        require(type(event['sequence']) is int and event['sequence'] == index and
                event['previous_sha256'] == previous and digest(body) == event['sha256'], 'EVENT_CHAIN')
        previous = event['sha256']
    reconstructed = run_script(payload['scenario'])
    require(json_bytes(reconstructed) == json_bytes(record), 'SEMANTIC_REPLAY_MISMATCH')
    return {'schema': 'efs-offline-integration-review/1', 'artifact': ARTIFACT, 'version': VERSION,
            'passed': True, 'label': LABEL, 'record_sha256': expected_sha256,
            'event_chain_verified': True, 'semantic_reconstruction_verified': True,
            'new_provider_requests': 0, 'original_study_files_opened': 0,
            'original_scores_changed': False, 'reservations_released': False,
            'independent_execution_attestation': False}
