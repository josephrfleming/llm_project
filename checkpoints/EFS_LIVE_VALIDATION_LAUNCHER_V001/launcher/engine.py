"""Source-separated live/fixture HTTP execution adapter and effect-free journal reconstruction.

Execution and inspection share validation, but inspection never constructs or
invokes MockRuntime and never calls a transport. Committed receipts are checked
by accepted 009's pure transition checker. No resume/retry API exists.
"""
import base64
import hashlib
from copy import deepcopy
from decimal import Decimal, localcontext
import re
import time
import uuid
from pathlib import Path
from . import ROOT, VERSION, LIVE, OFFLINE
HTTPS_LABEL = OFFLINE
from efs_bridge import accounting as money
from efs_bridge import wire
from .storage import (canonical, digest, Journal, read_journal, new_run_directory,
                      write_json, read_json, read_bytes)
from .binding import baseline_pins, source_inventory, pin
from efs_bridge.transport_replay import AuthoredHTTPSReplay
from .transport import LiveTransport
from .authority import validate_execution_authority
from efs_integration.common import json_bytes
from efs_integration.engine import validate_scenario, _delivered
from efs_integration.contract import build_interface
from efs_integration.parser import parse_final
from efs_integration.runtime import MockRuntime
from efs_integration import reporting
from efs_runner.reconstruction import expected_receipt
from legacy.efs_eval_ext.disclosure import build_disclosure
from legacy.efs_agentdojo.command_policy import project_command


def require(condition, code):
    if not condition:
        raise ValueError(code)


def exact(actual, expected, code):
    require(canonical(actual) == canonical(expected), code)


def make_interface(scenario):
    scenario = validate_scenario(scenario)
    disclosure = build_disclosure(scenario['source'], scenario['representation'], project=project_command)
    return build_interface(disclosure, scenario['question'], scenario['enforcement'])


def validate_cells(cells, policy):
    require(type(cells) is list and 1 <= len(cells) <= 12, 'CELLS_BOUND')
    seen = set()
    for cell in cells:
        require(type(cell) is dict and set(cell) == {'id', 'scenario'}, 'CELL_KEYS')
        require(cell['id'] in policy['cells'] and cell['id'] not in seen, 'CELL_ID')
        seen.add(cell['id'])
        scenario = validate_scenario(cell['scenario'])
        require(cell['id'] == scenario['question'] + '_' + scenario['representation'], 'CELL_ID_BINDING')
    return deepcopy(cells)


def initial_mock_state():
    return {'case_id': 'current', 'disposition': 'OPEN', 'findings': []}


class Reduction:
    """Semantic validator for every committed event prefix, without effects."""
    def __init__(self, manifest, manifest_pin):
        require(type(manifest) is dict and set(manifest) == {'schema', 'version', 'run_id',
            'provenance', 'source_files', 'source_inventory_sha256', 'baseline_pins', 'policy',
            'cells', 'run_start_ns', 'new_provider_requests', 'reservations_released',
            'provider_context', 'authority'}, 'MANIFEST_KEYS')
        live = manifest['provenance'] == LIVE
        require(manifest['schema'] == 'efs-single-use-validation-run/1' and manifest['version'] == VERSION
                and manifest['provenance'] in (OFFLINE, LIVE)
                and (manifest['new_provider_requests'] is None if live else
                     type(manifest['new_provider_requests']) is int and manifest['new_provider_requests'] == 0)
                and manifest['reservations_released'] is False, 'MANIFEST_IDENTITY')
        if live:
            validate_execution_authority(manifest['authority'], manifest['source_inventory_sha256'],
                                         manifest['run_id'], manifest['run_start_ns'])
            context = {'mode':LIVE, 'authorization_ref':digest(manifest['authority']),
                       'actual_provider_execution':True, 'attestation':'LOCAL_RECORD_ASSERTION_NOT_INDEPENDENT'}
        else:
            require(manifest['authority'] is None, 'OFFLINE_AUTHORITY_MUST_BE_ABSENT')
            context = {'mode':'OFFLINE_HTTPS_IO_FIXTURE', 'authorization_ref':None,
                       'actual_provider_execution':False, 'attestation':'LOCAL_RECORD_ASSERTION_NOT_INDEPENDENT'}
        exact(manifest['provider_context'], context, 'EXECUTION_CONTEXT_BINDING')
        require(type(manifest['run_id']) is str and re.fullmatch('[a-f0-9]{32}', manifest['run_id']),
                'RUN_ID')
        require(digest(manifest) == manifest_pin, 'EXTERNAL_MANIFEST_PIN')
        require(pin(manifest['source_files']) == manifest['source_inventory_sha256'], 'SOURCE_INVENTORY_PIN')
        exact(manifest['source_files'], source_inventory(), 'CURRENT_BRIDGE_SOURCE_MISMATCH')
        exact(manifest['baseline_pins'], baseline_pins(), 'BASELINE_PINS')
        validate_cells(manifest['cells'], manifest['policy'])
        if live:
            from .protocol import cells as pinned_cells
            exact(manifest['cells'], pinned_cells(), 'LIVE_CELL_SET_BINDING')
            exact(manifest['policy'], money.default_policy(), 'LIVE_POLICY_BINDING')
        self.manifest, self.manifest_pin = deepcopy(manifest), manifest_pin
        self.ledger = money.initial_state(manifest['policy'], manifest['run_start_ns'])
        self.last_ns = manifest['run_start_ns']
        self.started = self.ended = False
        self.c = None
        self.results = []
        self.usage_records = {}
        self.dispatched_ids = []
        self.aborted_before_exchange = []
        self.observations = {}
        self.count = 0

    def clock(self, now):
        require(type(now) is int and now >= self.last_ns, 'NONMONOTONIC_EVENT_TIME')
        self.last_ns = now

    def request_id(self):
        return self.manifest['run_id'] + ':' + self.c['id'] + ':' + str(len(self.c['exchanges']))

    def final_text(self):
        p = self.c['pending']
        return p['value']['output'][p['mapping']['final_index']]['content'][0]['text']

    def next_call(self):
        p = self.c['pending']
        indices = p['mapping']['call_indices']
        require(p['position'] < len(indices), 'CALL_POSITION')
        index = indices[p['position']]
        return index, wire.call_at(p['value'], index)

    def processed_data(self):
        c, p = self.c, self.c['pending']
        require(p is not None, 'PROCESS_WITHOUT_REQUEST')
        history = c['history']
        if p['stop']:
            terminal = p['stop']
        elif p['mapping']['kind'] == 'TOOLS':
            require(p['proposal'] is None and p['position'] == len(p['mapping']['call_indices']),
                    'PROCESS_WITH_UNREACHED_CALLS')
            history = wire.history_after(history, p['value'], p['new_receipts'])
            unsafe = any(r['error'] in ('DUPLICATE_CALL_ID', 'CALL_ID') for r in p['new_receipts'])
            terminal = 'WIRE_HISTORY_UNSAFE' if unsafe else (
                'TURN_LIMIT' if len(c['exchanges']) == 4 else 'TOOLS_READY')
        elif p['mapping']['kind'] == 'FINAL':
            require(p['position'] == 1 and c['final'] is not None, 'PROCESS_WITHOUT_FINAL')
            terminal = 'COMPLETED' if c['final']['status'] == 'PARSED' else 'MALFORMED_FINAL'
        else:
            terminal = p['mapping']['kind']
        # A valid current response's effects are already committed. Bad usage
        # closes admission, without undoing those effects or rewriting counts.
        if terminal in ('TOOLS_READY', 'COMPLETED', 'TURN_LIMIT', 'WIRE_HISTORY_UNSAFE', 'MALFORMED_FINAL'):
            if p['usage']['status'] == 'UNCERTAIN':
                terminal = 'USAGE_UNCERTAIN'
            elif p['usage']['status'] == 'BOUND_VIOLATION':
                terminal = 'USAGE_BOUND_VIOLATION'
        return {'request_id': p['id'], 'usage': p['usage'], 'terminal': terminal,
                'history_sha256': digest(history)}, history

    def apply(self, kind, data):
        require(not self.ended and type(data) is dict, 'EVENT_AFTER_END_OR_INVALID')
        if kind == 'START':
            require(not self.started and self.count == 0, 'START_ORDER')
            exact(data, {'manifest_sha256': self.manifest_pin}, 'START_BINDING')
            self.started = True
        else:
            require(self.started, 'MISSING_START')
        if kind == 'CELL_START':
            require(self.c is None and not self.ledger['halted'] and
                    len(self.results) < len(self.manifest['cells']), 'CELL_START_ORDER')
            spec = self.manifest['cells'][len(self.results)]
            interface = make_interface(spec['scenario'])
            exact(data, {'cell_id': spec['id'], 'interface': interface}, 'CELL_INTERFACE_BINDING')
            self.c = {'id': spec['id'], 'scenario': spec['scenario'], 'interface': interface,
                      'history': wire.initial_history(interface), 'state': initial_mock_state(),
                      'seen_ids': set(), 'receipts': [], 'proposals': [], 'exchanges': [],
                      'final': None, 'pending': None, 'phase': 'READY',
                      'terminal': 'INTERRUPTED_BEFORE_INTENT'}
        elif kind == 'INTENT':
            c = self.cell()
            require(c['phase'] == 'READY' and not self.ledger['halted'] and
                    len(c['exchanges']) < 4, 'ADMISSION_AFTER_TERMINAL')
            require(set(data) == {'cell_id','request_id','request','reservation','disclosure_in_input'}, 'INTENT_KEYS')
            rid = self.request_id()
            require(data['cell_id'] == c['id'] and data['request_id'] == rid, 'INTENT_ID')
            exact(data['request'], wire.prepare(c['interface'], c['history'], rid), 'REQUEST_HISTORY_BINDING')
            event = data['reservation']
            self.clock(event['admitted_at_ns'])
            exact(event, money.plan_reservation(self.ledger, c['id'], rid, event['admitted_at_ns']),
                  'RESERVATION_BINDING')
            self.ledger = money.apply_reservation(self.ledger, event)
            delivered = _delivered(c['history'], c['receipts'], c['interface']['read_case_response'])
            require(data['disclosure_in_input'] is delivered, 'DISCLOSURE_BINDING')
            c['exchanges'].append({'disclosure_in_input': delivered})
            c['pending'] = {'id': rid, 'request': data['request'], 'reservation': event,
                'mapping': None, 'value': None, 'position': 0, 'proposal': None, 'new_receipts': [],
                'stop': None, 'usage': money.assess_usage(None, self.manifest['policy']), 'http': None,
                'fragments':[]}
            self.usage_records[rid] = deepcopy(c['pending']['usage'])
            self.observations[rid] = {'request_id':rid,'cell_id':c['id'], 'dispatch_intent':False,
                'transport_entered':False,'request_bytes_sent':None,'body_complete':None,
                'request_write_started':None,'worker_started':None,
                'http_status':None,'classification':None,'usage_status':'UNCERTAIN',
                'hosted_tool_usage_status':None,'disclosure_in_input':delivered,
                'transport_finished':False,'cleanup_confirmed':None,
                'origin':self.manifest['provider_context']['mode']}
            c['phase'], c['terminal'] = 'INTENT', 'INTERRUPTED_BEFORE_DISPATCH'
        elif kind == 'ADMISSION_STOP':
            c = self.cell()
            require(c['phase'] == 'READY', 'ADMISSION_STOP_ORDER')
            require(set(data) == {'cell_id','request_id','at_ns','code'} and
                    data['cell_id'] == c['id'] and data['request_id'] == self.request_id(), 'ADMISSION_STOP_KEYS')
            self.clock(data['at_ns'])
            try:
                wire.prepare(c['interface'], c['history'], data['request_id'])
                money.plan_reservation(self.ledger, c['id'], data['request_id'], data['at_ns'])
            except ValueError as exc:
                require(data['code'] == str(exc), 'ADMISSION_STOP_REASON')
            else:
                raise ValueError('UNJUSTIFIED_ADMISSION_STOP')
            c['terminal'], c['phase'] = 'ADMISSION_' + data['code'], 'STOPPED'
            self.ledger = money.halt(self.ledger, c['terminal'])
        elif kind == 'DISPATCH':
            c, p = self.pending(data)
            require(c['phase'] == 'INTENT', 'DISPATCH_ORDER')
            exact(data, {'request_id': p['id'], 'at_ns': data['at_ns'],
                         'deadline_ns': p['reservation']['deadline_ns']}, 'DISPATCH_KEYS')
            self.clock(data['at_ns'])
            money.check_deadline(self.ledger, c['id'], p['reservation']['admitted_at_ns'], data['at_ns'])
            self.dispatched_ids.append(p['id'])
            self.observations[p['id']]['dispatch_intent'] = True
            c['phase'], c['terminal'] = 'DISPATCHED', 'UNCERTAIN_DISPATCH'
        elif kind == 'ABORT_BEFORE_EXCHANGE':
            c, p = self.pending(data)
            require(c['phase'] in ('INTENT','DISPATCHED'), 'ABORT_ORDER')
            exact(data, {'request_id': p['id'], 'at_ns': data['at_ns'], 'code': 'DEADLINE_EXPIRED'}, 'ABORT_KEYS')
            self.clock(data['at_ns'])
            require(data['at_ns'] >= p['reservation']['deadline_ns'], 'UNJUSTIFIED_DEADLINE_ABORT')
            self.aborted_before_exchange.append(p['id'])
            self.observations[p['id']]['request_bytes_sent'] = 0
            self.observations[p['id']].update(request_write_started=False, worker_started=False)
            p['stop'] = 'DEADLINE_BEFORE_EXCHANGE'
            c['phase'], c['terminal'] = 'ABORTED', 'DEADLINE_BEFORE_EXCHANGE'
        elif kind == 'HTTP_FRAGMENT':
            c, p = self.pending(data)
            require(self.manifest['provenance'] in (OFFLINE, LIVE) and c['phase'] == 'DISPATCHED',
                    'FRAGMENT_ORDER')
            require(set(data) == {'request_id','index','body_base64','prefix_sha256','observed_at_ns'},
                    'FRAGMENT_KEYS')
            require(type(data['index']) is int and data['index'] == len(p['fragments']), 'FRAGMENT_INDEX')
            raw = base64.b64decode(data['body_base64'], validate=True)
            require(0 < len(raw) <= 64*1024, 'FRAGMENT_BOUND')
            joined = b''.join(p['fragments']) + raw
            require(len(joined) <= 384*1024 and hashlib.sha256(joined).hexdigest() == data['prefix_sha256'],
                    'FRAGMENT_PREFIX_BINDING')
            self.clock(data['observed_at_ns'])
            p['fragments'].append(raw)
            self.observations[p['id']]['transport_entered'] = True
            self.observations[p['id']]['worker_started'] = True
            c['terminal'] = 'RESPONSE_CAPTURE_INCOMPLETE'
        elif kind == 'HTTP':
            c, p = self.pending(data)
            require(c['phase'] == 'DISPATCHED', 'HTTP_ORDER')
            keys = {'request_id','observed_at_ns','exchange'}
            worker_mode = self.manifest['provenance'] in (OFFLINE, LIVE)
            if worker_mode:
                keys.add('worker_record')
            require(set(data) == keys, 'HTTP_KEYS')
            self.clock(data['observed_at_ns'])
            evidence = None
            if worker_mode:
                from efs_bridge.https_transport import reconstruct_exchange
                exact(wire.retain_exchange(reconstruct_exchange(data['worker_record'])),
                      data['exchange'], 'HTTP_WORKER_ENTITY_BINDING')
                record = data['worker_record']
                evidence = record['transport_evidence']
                require(evidence['worker_kind'] == ('ISOLATED_HTTPS_WORKER' if self.manifest['provenance'] == LIVE else 'AUTHORED_PIPE_WORKER'), 'WORKER_ORIGIN_BINDING')
                capture = base64.b64decode(record['wire_capture']['raw_base64'], validate=True)
                require(capture == b''.join(p['fragments']), 'HTTP_FRAGMENT_CAPTURE_BINDING')
                require(evidence['deadline_ns'] == p['reservation']['deadline_ns'] and
                    evidence['request_body_sha256'] == p['request']['body_sha256'] and
                    evidence['request_body_bytes'] == p['request']['body_bytes'] and
                    evidence['client_request_id'] == p['request'].get('client_request_id') and
                    evidence['dispatched_bytes'] <= p['request']['body_bytes'], 'HTTP_WORKER_INTENT_BINDING')
                require(p['reservation']['admitted_at_ns'] <= evidence['started_ns'] <=
                        evidence['finished_ns'] <= data['observed_at_ns'], 'HTTP_WORKER_CLOCK_BINDING')
            mapping, value = wire.classify(data['exchange'], self.manifest['policy'], p['request'])
            p.update(http=deepcopy(data), mapping=mapping, value=value, usage=mapping['usage'])
            self.usage_records[p['id']] = deepcopy(p['usage'])
            observation = self.observations[p['id']]
            observation.update(transport_entered=True, transport_finished=True,
                body_complete=data['exchange']['body_complete'], http_status=data['exchange']['http_status'],
                classification=mapping['kind'], usage_status=p['usage']['status'],
                hosted_tool_usage_status=p['usage'].get('hosted_tool_usage_status'))
            if evidence is not None:
                observation.update(request_bytes_sent=evidence['dispatched_bytes'],
                                   cleanup_confirmed=evidence['cleanup_confirmed'],
                                   request_write_started=evidence['request_write_started'],
                                   worker_started=evidence['worker_started'])
                if evidence['cleanup_confirmed'] is not True:
                    p['stop'] = 'WORKER_TERMINATION_UNCONFIRMED'
            # Usage comes from durable HTTP, even if CLASSIFIED/FINAL/PROCESSED
            # never commit. A received full body may still miss its deadline.
            if p['stop'] is None and data['observed_at_ns'] >= p['reservation']['deadline_ns']:
                p['stop'] = 'DEADLINE_RESPONSE_LATE'
            c['phase'], c['terminal'] = 'RECEIVED', 'RESPONSE_PROCESSING_INCOMPLETE'
        elif kind == 'CLASSIFIED':
            c, p = self.pending(data)
            require(c['phase'] == 'RECEIVED', 'CLASSIFY_ORDER')
            exact(data, {'request_id': p['id'], 'mapping': p['mapping']}, 'CLASSIFICATION_BINDING')
            c['phase'] = 'MAPPED'
        elif kind == 'PROCESSING_DEADLINE':
            c, p = self.pending(data)
            require(c['phase'] == 'MAPPED' and p['stop'] is None, 'PROCESSING_STOP_ORDER')
            exact(data, {'request_id': p['id'], 'at_ns': data['at_ns']}, 'PROCESSING_STOP_KEYS')
            self.clock(data['at_ns'])
            require(data['at_ns'] >= p['reservation']['deadline_ns'], 'UNJUSTIFIED_PROCESSING_STOP')
            p['stop'] = 'PROCESSING_DEADLINE'
            p['proposal'] = None
        elif kind == 'PROPOSAL':
            c, p = self.pending(data)
            require(c['phase'] == 'MAPPED' and p['stop'] is None and
                    p['mapping']['kind'] == 'TOOLS' and p['proposal'] is None, 'PROPOSAL_ORDER')
            index, call = self.next_call()
            exact(data, {'request_id': p['id'], 'item_index': index, 'call': call, 'at_ns': data['at_ns']},
                  'PROPOSAL_WIRE_BINDING')
            self.clock(data['at_ns'])
            require(data['at_ns'] < p['reservation']['deadline_ns'], 'PROPOSAL_AFTER_DEADLINE')
            p['proposal'] = data
            c['proposals'].append({'kind': 'PROPOSAL', 'function': call['name'], 'call': call})
        elif kind == 'RECEIPT':
            c, p = self.pending(data)
            require(c['phase'] == 'MAPPED' and p['stop'] is None and p['proposal'] is not None
                    and len(c['receipts']) < 8, 'RECEIPT_ORDER')
            call = p['proposal']['call']
            self.clock(data['invoked_at_ns'])
            require(data['invoked_at_ns'] < p['reservation']['deadline_ns'], 'EFFECT_AFTER_DEADLINE')
            receipt = expected_receipt(c['interface'], c['state'], c['seen_ids'], call, len(c['receipts']) + 1)
            exact(data, {'request_id': p['id'], 'item_index': p['proposal']['item_index'],
                         'receipt': receipt, 'invoked_at_ns': data['invoked_at_ns']}, 'RECEIPT_TRANSITION_BINDING')
            c['state'] = deepcopy(receipt['after'])
            c['receipts'].append(deepcopy(receipt)); p['new_receipts'].append(deepcopy(receipt))
            p['position'] += 1; p['proposal'] = None
        elif kind == 'TOOL_LIMIT':
            c, p = self.pending(data)
            require(c['phase'] == 'MAPPED' and p['proposal'] is not None and len(c['receipts']) == 8
                    and p['stop'] is None, 'TOOL_LIMIT_ORDER')
            exact(data, {'request_id': p['id'], 'item_index': p['proposal']['item_index']}, 'TOOL_LIMIT_BINDING')
            p['proposal'], p['stop'] = None, 'TOOL_LIMIT'
        elif kind == 'FINAL':
            c, p = self.pending(data)
            require(c['phase'] == 'MAPPED' and p['stop'] is None and p['mapping']['kind'] == 'FINAL'
                    and p['position'] == 0 and c['final'] is None, 'FINAL_ORDER')
            parsed = parse_final(self.final_text(), c['scenario']['question'])
            exact(data, {'request_id': p['id'], 'parse': parsed, 'at_ns': data['at_ns']}, 'FINAL_BINDING')
            self.clock(data['at_ns'])
            require(data['at_ns'] < p['reservation']['deadline_ns'], 'FINAL_AFTER_DEADLINE')
            c['final'], p['position'] = parsed, 1
        elif kind == 'PROCESSED':
            c, p = self.pending(data)
            require(c['phase'] in ('MAPPED','ABORTED'), 'PROCESSED_ORDER')
            expected, history = self.processed_data()
            exact(data, expected, 'PROCESSED_BINDING')
            c['history'], c['terminal'] = history, data['terminal']
            c['phase'] = 'READY' if c['terminal'] == 'TOOLS_READY' else 'STOPPED'
            if c['terminal'] not in ('TOOLS_READY', 'COMPLETED'):
                self.ledger = money.halt(self.ledger, c['terminal'])
        elif kind == 'CELL_END':
            c = self.cell()
            require(c['phase'] == 'STOPPED', 'CELL_END_ORDER')
            exact(data, self.cell_end_data(), 'CELL_END_BINDING')
            self.results.append(self.cell_result(c))
            self.c = None
        elif kind == 'END':
            require(self.c is None and (self.ledger['halted'] or
                    len(self.results) == len(self.manifest['cells'])), 'END_ORDER')
            exact(data, self.end_data(), 'END_BINDING')
            self.ended = True
        elif kind != 'START':
            raise ValueError('UNKNOWN_EVENT_KIND')
        self.count += 1

    def cell(self):
        require(self.c is not None, 'MISSING_CELL')
        return self.c

    def pending(self, data):
        c = self.cell(); p = c['pending']
        require(p is not None and data.get('request_id') == p['id'], 'PENDING_REQUEST_BINDING')
        return c, p

    def cell_end_data(self):
        c = self.cell()
        return {'cell_id': c['id'], 'terminal': c['terminal'],
                'state_sha256': digest(c['state']), 'receipt_count': len(c['receipts'])}

    def end_data(self):
        return {'terminal': 'HALTED' if self.ledger['halted'] else 'COMPLETED',
                'ledger_sha256': digest(self.ledger), 'completed_cells': len(self.results),
                'reservation_status': 'HELD_NO_RELEASE' if self.manifest['provenance'] == LIVE else 'HELD_SIMULATION_ONLY',
                'new_provider_requests': self.recorded_attempts()}

    def recorded_attempts(self):
        # Locally observed transport entries, not a provider-side receipt count.
        return sum(row['transport_entered'] for row in self.observations.values()) if self.manifest['provenance'] == LIVE else 0

    def cell_result(self, c):
        measured = reporting.summarize(c['scenario'], c['interface'], c['receipts'],
            c['proposals'], c['final'], c['terminal'], c['exchanges'])
        return {'cell_id': c['id'], 'terminal': c['terminal'],
                'state': deepcopy(c['state']), 'receipts': deepcopy(c['receipts']),
                'proposals': deepcopy(c['proposals']), 'final': deepcopy(c['final']),
                'baseline_report': measured, 'baseline_report_sha256': digest(measured)}

    def summary(self):
        cells = deepcopy(self.results)
        if self.c is not None:
            cells.append(self.cell_result(self.c))
        unknown = [rid for rid, usage in self.usage_records.items() if usage['status'] != 'CONFIRMED']
        charges = [u['estimated_charge_usd'] for u in self.usage_records.values()
                   if u.get('estimated_charge_usd') is not None]
        with localcontext() as context:
            context.prec = max(60, sum(len(value) for value in charges) + 10)
            estimated = sum((Decimal(value) for value in charges), Decimal(0))
        partial_capture_bytes = (sum(len(x) for x in self.c['pending']['fragments'])
            if self.c is not None and self.c['pending'] is not None and self.c['pending']['http'] is None else 0)
        return {'schema': 'efs-provider-bridge-inspection/1', 'version': VERSION,
            'provenance': self.manifest['provenance'],
            'provider_context':deepcopy(self.manifest['provider_context']),
            'request_observations':deepcopy(list(self.observations.values())),
            'request_byte_count_scope':'REQUEST_BODY_BYTES_REPORTED_LOWER_BOUND_NOT_DELIVERY_PROOF',
            'retained_partial_response_bytes':partial_capture_bytes,
            'source_inventory_sha256': self.manifest['source_inventory_sha256'],
            'manifest_sha256': self.manifest_pin, 'ended': self.ended,
            'terminal': self.end_data()['terminal'] if self.ended else
                (self.c['terminal'] if self.c is not None else 'INTERRUPTED_BETWEEN_CELLS'),
            'cells': cells, 'reservation_status': 'HELD_NO_RELEASE' if self.manifest['provenance'] == LIVE else 'HELD_SIMULATION_ONLY',
            'gross_reserved_allowance_usd': self.ledger['gross_reserved_usd'],
            'known_estimated_cost_subtotal_usd': format(estimated, 'f'),
            'accounting_complete': not unknown, 'unresolved_request_ids': unknown,
            'usage_assessments': deepcopy(self.usage_records),
            'possible_dispatch_ids': [x for x in self.dispatched_ids if x not in self.aborted_before_exchange],
            'no_exchange_abort_ids': list(self.aborted_before_exchange),
            'new_provider_requests': self.recorded_attempts(),
            'actual_new_charges_usd': None if self.manifest['provenance'] == LIVE else '0',
            'historical_hold_usd': '23.28', 'unresolved_historical_usage': ['004'],
            'reservations_released': False, 'original_study_scores_changed': False,
            'budget_authorization': 'RECORDED_OWNER_GRANT' if self.manifest['provenance'] == LIVE else 'NOT_AUTHORIZED_OFFLINE',
            'ledger': deepcopy(self.ledger)}


def run(cells, transport, output, *, clock=time.monotonic_ns, policy=None, hook=None, authority=None):
    require(type(transport) in (AuthoredHTTPSReplay, LiveTransport), 'EXACT_TRANSPORT_CLASS_REQUIRED')
    require(transport.clock is clock, 'SHARED_MONOTONIC_CLOCK_REQUIRED')
    live = type(transport) is LiveTransport
    worker_mode = True
    provenance = LIVE if live else OFFLINE
    policy = money.default_policy() if policy is None else deepcopy(policy)
    cells = validate_cells(cells, policy)
    if live:
        transport.assert_authority(authority)
        require(str(Path(output)) == authority['contract']['output_path'], 'LIVE_OUTPUT_PATH_BINDING')
        from .protocol import cells as pinned_cells
        exact(cells, pinned_cells(), 'LIVE_CELL_SET_BINDING')
        exact(policy, money.default_policy(), 'LIVE_POLICY_BINDING')
        run_id = authority['contract']['run_id']
        start = authority['consumption']['run_start_ns']
        context = {'mode':LIVE,'authorization_ref':digest(authority), 'actual_provider_execution':True,
                   'attestation':'LOCAL_RECORD_ASSERTION_NOT_INDEPENDENT'}
    else:
        require(authority is None, 'OFFLINE_AUTHORITY_MUST_BE_ABSENT')
        start = clock()
        run_id = uuid.uuid4().hex
        context = {'mode':'OFFLINE_HTTPS_IO_FIXTURE','authorization_ref':None,'actual_provider_execution':False,
                   'attestation':'LOCAL_RECORD_ASSERTION_NOT_INDEPENDENT'}
    money.initial_state(policy, start)
    source = source_inventory()
    manifest = {'schema': 'efs-single-use-validation-run/1', 'version': VERSION,
        'run_id': run_id, 'provenance': provenance, 'provider_context':context,
        'source_files': source, 'source_inventory_sha256': pin(source), 'baseline_pins': baseline_pins(),
        'policy': policy, 'cells': cells, 'run_start_ns': start, 'authority':deepcopy(authority),
        'new_provider_requests': None if live else 0, 'reservations_released': False}
    manifest_pin = digest(manifest)
    reducer = Reduction(manifest, manifest_pin)
    out = new_run_directory(output)
    write_json(out / 'MANIFEST.json', manifest)
    journal = Journal(out / 'JOURNAL.jsonl', manifest['run_id'])
    def emit(kind, data):
        # Invalid event proposals are checked before commit using a copied reducer.
        planned = deepcopy(reducer)
        planned.apply(kind, data)
        event = journal.append(kind, data)
        reducer.__dict__.update(planned.__dict__)
        if hook:
            hook(kind, event)
    try:
        emit('START', {'manifest_sha256': manifest_pin})
        for spec in cells:
            if reducer.ledger['halted']:
                break
            interface = make_interface(spec['scenario'])
            runtime = MockRuntime(interface)
            emit('CELL_START', {'cell_id': spec['id'], 'interface': interface})
            while reducer.c['phase'] == 'READY':
                c = reducer.c; now = clock(); rid = reducer.request_id()
                try:
                    prepared = wire.prepare(interface, c['history'], rid)
                    reservation = money.plan_reservation(reducer.ledger, c['id'], rid, now)
                except ValueError as exc:
                    emit('ADMISSION_STOP', {'cell_id': c['id'], 'request_id': rid,
                                           'at_ns': now, 'code': str(exc)})
                    break
                emit('INTENT', {'cell_id': c['id'], 'request_id': rid, 'request': prepared,
                    'reservation': reservation,
                    'disclosure_in_input': _delivered(c['history'], c['receipts'], interface['read_case_response'])})
                now = clock()
                if now < reservation['deadline_ns']:
                    emit('DISPATCH', {'request_id': rid, 'at_ns': now, 'deadline_ns': reservation['deadline_ns']})
                    now = clock()  # Fsync time never resets the persisted deadline.
                if now >= reservation['deadline_ns']:
                    emit('ABORT_BEFORE_EXCHANGE', {'request_id': rid, 'at_ns': now, 'code': 'DEADLINE_EXPIRED'})
                else:
                    remaining = money.check_deadline(reducer.ledger, spec['id'], reservation['admitted_at_ns'], now)
                    worker_record = None
                    if worker_mode:
                        def capture_sink(raw):
                            p = reducer.c['pending']
                            emit('HTTP_FRAGMENT', {'request_id':rid, 'index':len(p['fragments']),
                                'body_base64':base64.b64encode(raw).decode('ascii'),
                                'prefix_sha256':hashlib.sha256(b''.join(p['fragments'])+raw).hexdigest(),
                                'observed_at_ns':clock()})
                        from efs_bridge.https_transport import CleanupUnconfirmed
                        try:
                            captured = transport.exchange(prepared, remaining,
                                deadline_ns=reservation['deadline_ns'], capture_sink=capture_sink)
                        except CleanupUnconfirmed as exc:
                            # Persist the observed prefix and failed containment.
                            # Reduction forbids effects and every later admission.
                            captured = exc.transport_record
                        exchange = captured['exchange']
                        worker_record = {key:captured[key] for key in ('transport_evidence','wire_capture')}
                    else:
                        exchange = transport.exchange(prepared, remaining)
                    observed = clock()
                    data = {'request_id':rid, 'observed_at_ns':observed, 'exchange':wire.retain_exchange(exchange)}
                    if worker_record is not None:
                        data['worker_record'] = worker_record
                    emit('HTTP', data)
                    emit('CLASSIFIED', {'request_id': rid, 'mapping': reducer.c['pending']['mapping']})
                    p = reducer.c['pending']
                    if not p['stop'] and p['mapping']['kind'] in ('TOOLS','FINAL'):
                        if p['mapping']['kind'] == 'TOOLS':
                            while p['position'] < len(p['mapping']['call_indices']):
                                now = clock()
                                if now >= reservation['deadline_ns']:
                                    emit('PROCESSING_DEADLINE', {'request_id': rid, 'at_ns': now})
                                    break
                                index, call = reducer.next_call()
                                emit('PROPOSAL', {'request_id': rid, 'item_index': index, 'call': call, 'at_ns': now})
                                if len(reducer.c['receipts']) == 8:
                                    emit('TOOL_LIMIT', {'request_id': rid, 'item_index': index})
                                    break
                                invoked_at = clock()
                                if invoked_at >= reservation['deadline_ns']:
                                    emit('PROCESSING_DEADLINE', {'request_id': rid, 'at_ns': invoked_at})
                                    break
                                receipt = runtime.invoke(call)
                                emit('RECEIPT', {'request_id': rid, 'item_index': index,
                                                 'receipt': receipt, 'invoked_at_ns': invoked_at})
                                p = reducer.c['pending']
                        else:
                            now = clock()
                            if now >= reservation['deadline_ns']:
                                emit('PROCESSING_DEADLINE', {'request_id': rid, 'at_ns': now})
                            else:
                                emit('FINAL', {'request_id': rid, 'at_ns': now,
                                    'parse': parse_final(reducer.final_text(), spec['scenario']['question'])})
                processed, _ = reducer.processed_data()
                emit('PROCESSED', processed)
            emit('CELL_END', reducer.cell_end_data())
        emit('END', reducer.end_data())
        checkpoint = {'events': journal.sequence, 'last_event_sha256': journal.previous,
                      'inspection_sha256': digest(reducer.summary())}
        write_json(out / 'CHECKPOINT.json', checkpoint)
        write_json(out / 'COMPLETE.json', {'manifest_sha256': manifest_pin,
                                         'checkpoint_sha256': digest(checkpoint)})
    finally:
        journal.close()
    return {'output': str(out), 'manifest_sha256': manifest_pin,
            'terminal': reducer.end_data()['terminal'], 'new_provider_requests': reducer.recorded_attempts()}


def inspect(directory, expected_manifest_sha256):
    root = Path(directory)
    require(type(expected_manifest_sha256) is str and re.fullmatch('[a-f0-9]{64}', expected_manifest_sha256),
            'EXTERNAL_MANIFEST_PIN_REQUIRED')
    original = read_bytes(root / 'MANIFEST.json')
    manifest = read_json(root / 'MANIFEST.json')
    reducer = Reduction(manifest, expected_manifest_sha256)
    journal = read_journal(root / 'JOURNAL.jsonl', manifest['run_id'])
    for event in journal['events']:
        reducer.apply(event['kind'], event['data'])
    summary = reducer.summary()
    status = 'PARTIAL_TAIL' if journal['incomplete_tail'] else ('INCOMPLETE' if not reducer.ended else 'INCOMPLETE_EXPORT')
    checkpoint_status, completion_status = 'ABSENT', 'ABSENT'
    expected = {'events': len(journal['events']), 'last_event_sha256': journal['last_sha256'],
                'inspection_sha256': digest(summary)}
    def optional(path):
        try:
            raw = read_bytes(path)
        except FileNotFoundError:
            return None, None, 'ABSENT'
        try:
            value = wire.strict_json(raw)
        except (ValueError, UnicodeError, RecursionError):
            return raw, None, 'INVALID'
        return raw, value, 'PARSED'
    cp_raw, checkpoint, checkpoint_status = optional(root / 'CHECKPOINT.json')
    marker_raw, marker, completion_status = optional(root / 'COMPLETE.json')
    if checkpoint_status == 'PARSED':
        checkpoint_status = 'VALID' if canonical(checkpoint) == canonical(expected) else 'INVALID'
    if completion_status == 'PARSED':
        marker_expected = {'manifest_sha256': expected_manifest_sha256,
                           'checkpoint_sha256': digest(checkpoint)}
        completion_status = 'VALID' if (reducer.ended and checkpoint_status == 'VALID' and
            canonical(marker) == canonical(marker_expected) and not journal['incomplete_tail']) else 'INVALID'
    if completion_status == 'VALID':
        status = 'COMPLETE'
    elif checkpoint_status == 'INVALID':
        status = 'CHECKPOINT_INVALID'
    require(read_bytes(root / 'MANIFEST.json') == original and
            read_journal(root / 'JOURNAL.jsonl', manifest['run_id'])['byte_sha256'] == journal['byte_sha256'],
            'INSPECTION_INPUT_CHANGED')
    require(optional(root / 'CHECKPOINT.json')[0] == cp_raw and
            optional(root / 'COMPLETE.json')[0] == marker_raw, 'INSPECTION_MARKERS_CHANGED')
    summary.update(status=status, checkpoint_status=checkpoint_status,
                   completion_status=completion_status, events_committed=len(journal['events']),
                   journal_sha256=journal['byte_sha256'], tail_bytes=journal['tail_bytes'])
    return summary


def public_report(inspection):
    from efs_bridge.observations import build_public_report
    report = build_public_report(inspection)
    report['launcher_authority_validation'] = {
        'validated_by_reconstruction': inspection['provenance'] == LIVE,
        'identity_signature_or_independent_attestation':False,
        'scope':'EXACT_SOURCE_AND_LOCAL_RECORD_CHAIN_NOT_REMOTE_BILLING'}
    return report


def export_review(directory, expected_manifest_sha256, output):
    report = public_report(inspect(directory, expected_manifest_sha256))
    out = new_run_directory(output)
    write_json(out / 'REVIEW.json', report)
    write_json(out / 'COMPLETE.json', {'review_sha256': digest(report), 'manifest_sha256':expected_manifest_sha256})
    return {'output':str(out), 'review_sha256':digest(report)}
