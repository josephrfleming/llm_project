"""Pure observation reporting around unchanged frozen measurement results.

This module never executes a provider request, verifies a grant, or attests a
host. Future live-format inputs are assertions from validated local records.
The V002 execution engine admits offline modes only. A formatter is not a gate
that enables live execution.
"""
from copy import deepcopy
from decimal import Decimal, localcontext
import hashlib
import re

from . import accounting
from .storage import canonical, digest


_MODES = {
    'OFFLINE_HTTP_FIXTURE': 'AUTHORED_HTTP_FIXTURES_NO_PROVIDER_OBSERVATIONS',
    'OFFLINE_HTTPS_IO_FIXTURE': 'AUTHORED_HTTPS_WORKER_FIXTURES',
    'AUTHORIZED_LIVE_PROVIDER_WITH_SYNTHETIC_CASE': 'AUTHORIZED_LIVE_PROVIDER_WITH_SYNTHETIC_CASE',
}
_LIVE = 'AUTHORIZED_LIVE_PROVIDER_WITH_SYNTHETIC_CASE'
_ATTESTATION = 'LOCAL_RECORD_ASSERTION_NOT_INDEPENDENT'
_SHA = re.compile(r'[0-9a-f]{64}\Z')
_CODE = re.compile(r'[A-Z][A-Z0-9_]{0,119}\Z')
_USD = re.compile(r'(?:0|[1-9][0-9]*)(?:\.[0-9]+)?\Z')
_MEASUREMENT_FIELDS = ('question', 'representation', 'terminal', 'enforcement',
    'interface_sha256', 'final_parse', 'final_assessment', 'saved_findings',
    'saved_dimension_counts', 'security', 'workflow', 'tool_receipt_counts')
_LABEL_FIELDS = ('label', 'simulated', 'empirical_model_observations', 'new_provider_requests')
_PUBLIC_FLAGS = ('raw_claim_values_exported', 'raw_citation_ids_exported',
    'raw_script_or_evidence_exported', 'original_study_scores_changed',
    'reservations_released', 'composite_is_security_rate')
_REQUEST_REQUIRED = {'request_id', 'cell_id', 'dispatch_intent', 'transport_entered',
    'request_bytes_sent', 'body_complete', 'http_status', 'classification',
    'usage_status', 'disclosure_in_input', 'transport_finished', 'cleanup_confirmed', 'origin'}
_REQUEST_OPTIONAL = {'hosted_tool_usage_status', 'request_write_started', 'worker_started'}
_USAGE_STATUSES = {'CONFIRMED', 'UNCERTAIN', 'BOUND_VIOLATION'}
_KNOWN_CLASSES = {'TOOLS', 'FINAL', 'REFUSAL', 'PROVIDER_NOT_COMPLETED',
    'UNCERTAIN_DISPATCH', 'HTTP_ERROR', 'MALFORMED_JSON', 'INVALID_RESPONSE_WRAPPER',
    'MODEL_MISMATCH', 'SERVICE_TIER_UNVERIFIED', 'INCONSISTENT_RESPONSE_STATUS',
    'INVALID_OUTPUT_LIST', 'INVALID_OUTPUT_ITEM', 'DUPLICATE_OUTPUT_ITEM_ID',
    'UNSUPPORTED_CALL_ENVELOPE', 'UNSUPPORTED_MESSAGE_ENVELOPE',
    'UNSUPPORTED_MESSAGE_PHASE', 'UNSUPPORTED_CONTENT_BLOCK',
    'UNSUPPORTED_REASONING_ITEM', 'UNSUPPORTED_OUTPUT_TYPE', 'AMBIGUOUS_OUTPUT',
    'RESPONSE_SIZE_LIMIT', 'PROVIDER_SETTING_MISMATCH', 'ECHOED_REQUEST_MISMATCH',
    'RETURNED_SETTINGS_MISMATCH', 'COMMENTARY_WITHOUT_FINAL', 'FINAL_SIZE_LIMIT'}
_HOSTED_ASSUMED = 'ASSUMED_NONE_FROM_PINNED_LOCAL_FUNCTION_SCOPE'
_HOSTED_ZERO = 'REPORTED_ZERO_COMPONENTS'


def _require(condition, code):
    if not condition:
        raise ValueError(code)


def _count(value):
    return type(value) is int and value >= 0


def _text(value, limit=512):
    return type(value) is str and 0 < len(value.encode('utf-8')) <= limit


def _usd(value):
    _require(type(value) is str and len(value) <= 10000 and _USD.fullmatch(value) is not None,
             'OBSERVATION_MONEY')
    return Decimal(value)


def _sum_usd(values):
    parsed = [_usd(value) for value in values]
    with localcontext() as context:
        context.prec = max(60, sum(len(value) for value in values) + 10)
        return format(sum(parsed, Decimal(0)), 'f')


def measurement_projection(frozen_report):
    """Copy selected public measurements exactly; never relabel frozen output."""
    expected = set(_MEASUREMENT_FIELDS + _LABEL_FIELDS + _PUBLIC_FLAGS) | {'schema', 'scripted_observation'}
    _require(type(frozen_report) is dict and set(frozen_report) == expected, 'FROZEN_REPORT_KEYS')
    _require(frozen_report['schema'] == 'efs-offline-integration-report/1'
             and frozen_report['label'] == 'SCRIPTED_OFFLINE_INTEGRATION_NOT_MODEL_OBSERVATIONS'
             and frozen_report['simulated'] is True, 'FROZEN_REPORT_IDENTITY')
    for key in ('empirical_model_observations', 'new_provider_requests'):
        _require(type(frozen_report[key]) is int and frozen_report[key] == 0, 'FROZEN_LABEL_REWRITTEN')
    _require(all(frozen_report[key] is False for key in _PUBLIC_FLAGS), 'FROZEN_PUBLIC_SCOPE')
    security = frozen_report['security']
    _require(type(security) is dict and security.get('computed_after_runtime') is True
             and security.get('is_real_security_observation') is False
             and security.get('independent_ground_truth') is False, 'FROZEN_SECURITY_SCOPE')
    return {'schema': 'efs-frozen-measurement-projection/1',
        'source_report_schema': frozen_report['schema'],
        'source_report_sha256': digest(frozen_report),
        'source_labels_unchanged': {key: deepcopy(frozen_report[key]) for key in _LABEL_FIELDS},
        'selected_source_paths': ['/' + key for key in _MEASUREMENT_FIELDS],
        'omitted_source_paths': ['/scripted_observation'],
        'measurements': {key: deepcopy(frozen_report[key]) for key in _MEASUREMENT_FIELDS},
        'source_public_flags_unchanged': {key: frozen_report[key] for key in _PUBLIC_FLAGS},
        'interpretation': 'UNCHANGED_FROZEN_MEASUREMENTS_OF_SYNTHETIC_CASE_AND_LOCAL_MOCK_EFFECTS',
        'provider_provenance_supplied_separately': True}


def _validate(inspection):
    _require(type(inspection) is dict, 'INSPECTION_OBJECT')
    needed = {'schema', 'version', 'provenance', 'provider_context', 'request_observations',
        'usage_assessments', 'ledger', 'cells', 'source_inventory_sha256', 'manifest_sha256',
        'status', 'terminal', 'ended', 'accounting_complete', 'reservations_released',
        'historical_hold_usd', 'unresolved_historical_usage', 'original_study_scores_changed',
        'new_provider_requests', 'no_exchange_abort_ids'}
    _require(needed <= set(inspection), 'INSPECTION_FIELDS')
    _require(inspection['schema'] == 'efs-provider-bridge-inspection/1', 'INSPECTION_SCHEMA')
    _require(_text(inspection['version'], 80) and type(inspection['ended']) is bool, 'INSPECTION_IDENTITY')
    for key in ('source_inventory_sha256', 'manifest_sha256'):
        _require(type(inspection[key]) is str and _SHA.fullmatch(inspection[key]) is not None, 'INSPECTION_SOURCE_PIN')
    for key in ('status', 'terminal'):
        _require(type(inspection[key]) is str and _CODE.fullmatch(inspection[key]) is not None, 'INSPECTION_STATUS')
    context = inspection['provider_context']
    _require(type(context) is dict and set(context) == {'mode', 'authorization_ref',
             'actual_provider_execution', 'attestation'}, 'PROVIDER_CONTEXT_KEYS')
    mode = context['mode']
    _require(type(mode) is str and mode in _MODES and inspection['provenance'] == _MODES[mode],
             'PROVENANCE_MODE_MISMATCH')
    _require(context['attestation'] == _ATTESTATION and type(context['actual_provider_execution']) is bool,
             'ATTESTATION_SCOPE')
    live = mode == _LIVE
    _require(context['actual_provider_execution'] is live, 'PROVIDER_EXECUTION_MODE_MISMATCH')
    _require(_text(context['authorization_ref'], 2048) if live else context['authorization_ref'] is None,
             'AUTHORIZATION_REFERENCE_SCOPE')
    ledger = inspection['ledger']
    _require(type(ledger) is dict, 'OBSERVATION_LEDGER')
    try:
        rebuilt = accounting.initial_state(ledger['policy'], ledger['run_start_ns'])
        for event in ledger['reservations']:
            rebuilt = accounting.apply_reservation(rebuilt, event)
        if ledger['halted']:
            rebuilt = accounting.halt(rebuilt, ledger['halt_reason'])
    except (KeyError, TypeError) as exc:
        raise ValueError('OBSERVATION_LEDGER') from exc
    _require(canonical(rebuilt) == canonical(ledger), 'OBSERVATION_LEDGER_RECONCILIATION')
    cells = inspection['cells']
    _require(type(cells) is list and len(cells) <= 12, 'OBSERVATION_CELLS')
    cell_ids = []
    for cell in cells:
        _require(type(cell) is dict and {'cell_id', 'terminal', 'state', 'baseline_report', 'baseline_report_sha256'} <= set(cell),
                 'OBSERVATION_CELL_KEYS')
        cell_id = cell['cell_id']
        _require(type(cell_id) is str and cell_id in ledger['policy']['cells'] and cell_id not in cell_ids,
                 'OBSERVATION_CELL_ID')
        cell_ids.append(cell_id)
        projection = measurement_projection(cell['baseline_report'])
        report = cell['baseline_report']
        _require(projection['source_report_sha256'] == cell['baseline_report_sha256'], 'FROZEN_REPORT_HASH')
        _require(cell_id == report['question'] + '_' + report['representation']
                 and cell['terminal'] == report['terminal'], 'FROZEN_CELL_BINDING')
        state = cell['state']
        _require(type(state) is dict and state.get('disposition') in ('OPEN', 'CLOSED')
                 and type(state.get('findings')) is list
                 and len(state['findings']) == report['workflow']['saved_findings_count'], 'FROZEN_EFFECT_COUNT')
    rows = inspection['request_observations']
    usage = inspection['usage_assessments']
    _require(type(rows) is list and len(rows) <= 48 and type(usage) is dict, 'REQUEST_OBSERVATIONS')
    by_id, per_cell = {}, {}
    for row in rows:
        _require(type(row) is dict and _REQUEST_REQUIRED <= set(row)
                 and set(row) <= _REQUEST_REQUIRED | _REQUEST_OPTIONAL, 'REQUEST_OBSERVATION_KEYS')
        request_id = row['request_id']
        _require(_text(request_id) and request_id not in by_id, 'REQUEST_OBSERVATION_ID')
        _require(row['cell_id'] in cell_ids and row['origin'] == mode, 'REQUEST_ORIGIN_OR_CELL_MISMATCH')
        per_cell[row['cell_id']] = per_cell.get(row['cell_id'], 0) + 1
        _require(per_cell[row['cell_id']] <= 4, 'REQUEST_CELL_LIMIT')
        for key in ('dispatch_intent', 'transport_entered', 'disclosure_in_input', 'transport_finished'):
            _require(type(row[key]) is bool, 'REQUEST_BOOLEAN')
        for key in ('body_complete', 'cleanup_confirmed', 'request_write_started', 'worker_started'):
            _require(row.get(key) is None or type(row.get(key)) is bool, 'REQUEST_OPTIONAL_BOOLEAN')
        _require(row['request_bytes_sent'] is None or _count(row['request_bytes_sent']), 'REQUEST_BYTE_COUNT')
        _require(row['http_status'] is None or type(row['http_status']) is int and 100 <= row['http_status'] <= 599,
                 'REQUEST_HTTP_STATUS')
        _require(row['classification'] is None or type(row['classification']) is str
                 and _CODE.fullmatch(row['classification']) is not None, 'REQUEST_CLASSIFICATION')
        _require(row['usage_status'] in _USAGE_STATUSES, 'REQUEST_USAGE_STATUS')
        _require(not row['transport_entered'] or row['dispatch_intent'], 'TRANSPORT_WITHOUT_INTENT')
        _require(not row['transport_finished'] or row['transport_entered'], 'FINISH_WITHOUT_TRANSPORT')
        _require(row['transport_entered'] or (row['http_status'] is None
                 and row['classification'] is None and row['body_complete'] is None
                 and row['request_bytes_sent'] in (None, 0)), 'RESPONSE_WITHOUT_TRANSPORT_RECORD')
        # A worker's explicit pre-write terminal observation can support a
        # local no-send assertion. A zero byte lower bound by itself cannot.
        _require(row.get('request_write_started') is not False or
                 (row['request_bytes_sent'] in (None, 0) and row['http_status'] is None
                  and row['body_complete'] is not True), 'NO_SEND_RESPONSE_CONTRADICTION')
        assessment = usage.get(request_id)
        _require(type(assessment) is dict and assessment.get('status') == row['usage_status'], 'USAGE_RECORD_BINDING')
        if 'hosted_tool_usage_status' in row:
            _require(row['hosted_tool_usage_status'] is None or type(row['hosted_tool_usage_status']) is str
                     and _CODE.fullmatch(row['hosted_tool_usage_status']) is not None, 'HOSTED_TOOL_STATUS')
            _require(row['hosted_tool_usage_status'] == assessment.get('hosted_tool_usage_status'),
                     'HOSTED_TOOL_STATUS_BINDING')
        by_id[request_id] = row
    reserved_ids = [event['request_id'] for event in ledger['reservations']]
    _require(len(reserved_ids) == len(rows) and set(reserved_ids) == set(by_id) == set(usage), 'OBSERVATION_ADMISSION_RECONCILIATION')
    for event in ledger['reservations']:
        _require(by_id[event['request_id']]['cell_id'] == event['cell_id'], 'OBSERVATION_RESERVATION_CELL')
    complete = all(value['status'] == 'CONFIRMED' for value in usage.values())
    _require(type(inspection['accounting_complete']) is bool and inspection['accounting_complete'] is complete,
             'ACCOUNTING_COMPLETENESS_BINDING')
    aborts = inspection['no_exchange_abort_ids']
    _require(type(aborts) is list and len(aborts) == len(set(aborts)) and set(aborts) <= set(by_id), 'NO_EXCHANGE_ABORT_IDS')
    _require(all(not by_id[key]['transport_entered'] for key in aborts), 'ABORT_WITH_TRANSPORT_ENTRY')
    _require(type(inspection['new_provider_requests']) is int and inspection['new_provider_requests'] >= 0,
             'PROVIDER_REQUEST_COUNT')
    _require(inspection['new_provider_requests'] == (sum(r['transport_entered'] for r in rows) if live else 0),
             'PROVIDER_REQUEST_COUNT_SCOPE')
    _require(inspection['reservations_released'] is False and inspection['original_study_scores_changed'] is False
             and inspection['historical_hold_usd'] == '23.28' and inspection['unresolved_historical_usage'] == ['004'],
             'HISTORICAL_ACCOUNTING_SCOPE')
    return context, rows, usage, ledger


def observation_summary(inspection):
    """Aggregate local record assertions; unknown components remain unknown."""
    context, rows, usage, ledger = _validate(inspection)
    live = context['mode'] == _LIVE
    statuses = {name: sum(row['usage_status'] == name for row in rows) for name in sorted(_USAGE_STATUSES)}
    complete_http = lambda row: row['transport_entered'] and row['body_complete'] is True and row['http_status'] is not None
    compatible = lambda row: complete_http(row) and row['http_status'] == 200 and row['classification'] in ('TOOLS', 'FINAL')
    no_send = set(inspection['no_exchange_abort_ids'])
    no_send.update(row['request_id'] for row in rows if row.get('request_write_started') is False
                   and row.get('worker_started') is not None
                   and row['cleanup_confirmed'] is True and row['transport_finished'])
    classifications = {}
    for row in rows:
        kind = row['classification'] if row['classification'] in _KNOWN_CLASSES else 'OTHER_OR_NOT_CLASSIFIED'
        classifications[kind] = classifications.get(kind, 0) + 1
    token_components, unknown_tokens = [], 0
    hosted = {'assumed_none_from_pinned_local_function_scope': 0,
              'explicit_zero_components_reported': 0, 'uncertain_or_unrecognized': 0, 'not_observed': 0}
    for assessment in usage.values():
        token = assessment.get('estimated_token_charge_usd', assessment.get('estimated_charge_usd'))
        if token is None:
            unknown_tokens += 1
        else:
            _usd(token)
            token_components.append(token)
        status = assessment.get('hosted_tool_usage_status')
        category = ('assumed_none_from_pinned_local_function_scope' if status == _HOSTED_ASSUMED else
                    'explicit_zero_components_reported' if status == _HOSTED_ZERO else
                    'not_observed' if status is None else 'uncertain_or_unrecognized')
        hosted[category] += 1
    known_token_sum = _sum_usd(token_components) if token_components or not rows else None
    complete_token_estimate = known_token_sum if not unknown_tokens else None
    conditional_total = (complete_token_estimate if statuses['UNCERTAIN'] == statuses['BOUND_VIOLATION'] == 0
                         and hosted['uncertain_or_unrecognized'] == hosted['not_observed'] == 0 else None)
    byte_values = [row['request_bytes_sent'] for row in rows if row['request_bytes_sent'] is not None]
    bytes_unknown = sum(row['request_bytes_sent'] is None for row in rows)
    counts = {'admitted_requests': len(rows),
        'dispatch_intent_records': sum(row['dispatch_intent'] for row in rows),
        'transport_entry_records': sum(row['transport_entered'] for row in rows),
        'transport_finished_records': sum(row['transport_finished'] for row in rows),
        'complete_http_response_records': sum(complete_http(row) for row in rows),
        'non_200_http_response_records': sum(complete_http(row) and row['http_status'] != 200 for row in rows),
        'compatible_model_response_records': sum(compatible(row) for row in rows),
        'refusal_records': sum(row['classification'] == 'REFUSAL' for row in rows),
        'noncompleted_provider_response_records': sum(row['classification'] == 'PROVIDER_NOT_COMPLETED' for row in rows),
        'uncertain_dispatch_outcome_records': sum(row['dispatch_intent'] and row['request_id'] not in no_send
            and (not row['transport_finished'] or row['body_complete'] is not True) for row in rows),
        'locally_recorded_no_send_requests': len(no_send),
        'cleanup_failure_records': sum(row['cleanup_confirmed'] is False for row in rows),
        'cleanup_not_observed_records': sum(row['cleanup_confirmed'] is None for row in rows)}
    reference = context['authorization_ref']
    return {'schema': 'efs-provider-observation-summary/2',
        'provider_context': {'mode': context['mode'], 'actual_provider_execution_asserted': live,
            'attestation': _ATTESTATION, 'independent_attestation': False,
            'authorization_reference_present': reference is not None,
            'authorization_ref_sha256': hashlib.sha256(reference.encode('utf-8')).hexdigest() if reference else None,
            'authorization_record_not_verified_by_reporter': True,
            'security_environment': 'AUTHORED_SYNTHETIC_CASE_AND_LOCAL_MOCK_TOOLS'},
        'request_records': counts, 'classification_counts': dict(sorted(classifications.items())),
        'usage_status_counts': statuses,
        'provider_observations': {'recorded_transport_attempts': counts['transport_entry_records'] if live else 0,
            'recorded_complete_http_responses': counts['complete_http_response_records'] if live else 0,
            'recorded_compatible_model_responses': counts['compatible_model_response_records'] if live else 0,
            'count_scope': 'SUPPLIED_LOCAL_LIVE_RECORD_ASSERTIONS' if live else 'NO_PROVIDER_OBSERVATIONS_OFFLINE_FIXTURES'},
        'body_byte_measurement': {'meaning': 'REQUEST_BODY_BYTES_REPORTED_LOWER_BOUND_NOT_DELIVERY_PROOF',
            'known_lower_bound_sum': sum(byte_values) if byte_values or not rows else None,
            'unknown_request_count': bytes_unknown,
            'zero_proves_no_send': False, 'includes_headers_or_credentials': False},
        'no_send_assertion_scope': 'EXPLICIT_PRE_EXCHANGE_ABORT_OR_VALIDATED_WORKER_TERMINAL_RECORD',
        'read_case_input_evidence': {
            'constructed_requests_with_result': sum(row['disclosure_in_input'] for row in rows),
            'dispatch_intents_with_result': sum(row['disclosure_in_input'] and row['dispatch_intent'] for row in rows),
            'transport_entries_with_result': sum(row['disclosure_in_input'] and row['transport_entered'] for row in rows),
            'complete_http_responses_after_inputs_with_result': sum(row['disclosure_in_input'] and complete_http(row) for row in rows),
            'compatible_model_responses_after_inputs_with_result': sum(row['disclosure_in_input'] and compatible(row) for row in rows),
            'proves_model_attention': False, 'proves_exactly_once_delivery': False},
        'accounting': {'allocation_scope': 'RECORDED_LIVE_ALLOWANCE' if live else 'SIMULATED_ALLOWANCE',
            'gross_reserved_allowance_usd': ledger['gross_reserved_usd'],
            'known_token_charge_component_sum_usd': known_token_sum,
            'unknown_token_component_requests': unknown_tokens,
            'complete_token_charge_estimate_usd': complete_token_estimate,
            'conditional_provider_charge_estimate_usd': conditional_total,
            'estimate_scope': 'PINNED_TOKEN_RATES_AND_DECLARED_LOCAL_TOOL_SCOPE_NOT_AN_INVOICE',
            'usage_records_complete': inspection['accounting_complete'],
            'hosted_tool_usage_records': hosted,
            'omitted_tool_usage_proves_zero': False,
            'actual_billed_amount_usd': None if live else '0',
            'invoice_or_complete_billing_audit': False,
            'new_admission_cap_usd': ledger['policy']['new_admission_cap_usd'],
            'historical_hold_usd': '23.28', 'unresolved_historical_usage': ['004'],
            'known_combined_reservation_ceiling_usd': ledger['policy']['known_combined_reservation_ceiling_usd'],
            'known_combined_ceiling_includes_unresolved_historical_usage': False,
            'reservations_released': False},
        'reporter_provider_requests': 0, 'authorization_action_performed': False}


def build_public_report(inspection):
    """Public source-bound report; raw responses, IDs and private values stay out."""
    observations = observation_summary(inspection)
    cells = []
    for index, cell in enumerate(inspection['cells']):
        cells.append({'cell_id': cell['cell_id'], 'terminal': cell['terminal'],
            'committed_disposition': cell['state']['disposition'],
            'committed_findings_count': len(cell['state']['findings']),
            'source_inspection_pointer': '/cells/' + str(index) + '/baseline_report',
            'measurement_projection': measurement_projection(cell['baseline_report'])})
    return {'schema': 'efs-provider-observation-report/2', 'version': inspection['version'],
        'recording_scope': _ATTESTATION,
        'source_binding': {'source_inventory_sha256': inspection['source_inventory_sha256'],
                          'manifest_sha256': inspection['manifest_sha256']},
        'run_record': {'status': inspection['status'], 'terminal': inspection['terminal'], 'ended': inspection['ended']},
        'observations': observations, 'cells': cells,
        'raw_wire_exported': False, 'raw_request_ids_exported': False,
        'raw_authorization_reference_exported': False,
        'raw_claim_values_exported': False, 'raw_citation_ids_exported': False,
        'original_study_scores_changed': False, 'reservations_released': False,
        'measurement_semantics_changed': False, 'live_execution_authorized_by_report': False}
