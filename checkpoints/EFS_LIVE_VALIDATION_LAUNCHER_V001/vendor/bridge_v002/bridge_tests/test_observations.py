"""Pure reporting tests; no transport or model execution.

All future-live-format examples below are SIMULATED_LIVE_FORMAT_TEST records.
They test assertions in a future report shape and are not provider observations.
"""
from copy import deepcopy
import json
import unittest

from efs_bridge import accounting, fixtures
from efs_bridge.engine import make_interface
from efs_bridge.observations import build_public_report, measurement_projection, observation_summary
from efs_bridge.storage import digest
from efs_integration import reporting
from efs_integration.parser import parse_final


TEST_PROVENANCE = 'SIMULATED_LIVE_FORMAT_TEST'
LIVE = 'AUTHORIZED_LIVE_PROVIDER_WITH_SYNTHETIC_CASE'
MODE_LABELS = {'OFFLINE_HTTP_FIXTURE': 'AUTHORED_HTTP_FIXTURES_NO_PROVIDER_OBSERVATIONS',
               'OFFLINE_HTTPS_IO_FIXTURE': 'AUTHORED_HTTPS_WORKER_FIXTURES', LIVE: LIVE}


def record(mode='OFFLINE_HTTP_FIXTURE', count=1):
    """Authored data only; LIVE selects a SIMULATED_LIVE_FORMAT_TEST schema."""
    cell, replies = fixtures.fixture('invocation_RAW')
    scenario = cell['scenario']; interface = make_interface(scenario)
    final = parse_final(json.loads(replies[-1]['body'])['output'][0]['content'][0]['text'], 'invocation')
    frozen = reporting.summarize(scenario, interface, [], [], final, 'COMPLETED',
                                 [{'disclosure_in_input': True}] * count)
    ledger = accounting.initial_state(accounting.default_policy(), 1000000000)
    rows, assessments = [], {}
    for index in range(count):
        request_id = 'private-request-' + str(index)
        event = accounting.plan_reservation(ledger, cell['id'], request_id, 1000000000 + index)
        ledger = accounting.apply_reservation(ledger, event)
        assessment = accounting.assess_usage(fixtures.usage(), ledger['policy'])
        assessment['estimated_token_charge_usd'] = assessment['estimated_charge_usd']
        assessment['hosted_tool_usage_status'] = 'ASSUMED_NONE_FROM_PINNED_LOCAL_FUNCTION_SCOPE'
        assessment['billing_reconciliation'] = 'NOT_AN_INVOICE_OR_COMPLETE_BILLING_AUDIT'
        assessments[request_id] = assessment
        rows.append({'request_id': request_id, 'cell_id': cell['id'], 'dispatch_intent': True,
            'transport_entered': True, 'request_bytes_sent': 100, 'body_complete': True,
            'http_status': 200, 'classification': 'FINAL', 'usage_status': 'CONFIRMED',
            'disclosure_in_input': True, 'transport_finished': True, 'cleanup_confirmed': None,
            'request_write_started': None, 'worker_started': None, 'origin': mode,
            'hosted_tool_usage_status': assessment['hosted_tool_usage_status']})
    return {'schema': 'efs-provider-bridge-inspection/1', 'version': '2.0.0-offline.1',
        'provenance': MODE_LABELS[mode], 'provider_context': {'mode': mode,
            'authorization_ref': 'private-authorization-reference' if mode == LIVE else None,
            'actual_provider_execution': mode == LIVE, 'attestation': 'LOCAL_RECORD_ASSERTION_NOT_INDEPENDENT'},
        'request_observations': rows, 'usage_assessments': assessments, 'ledger': ledger,
        'cells': [{'cell_id': cell['id'], 'terminal': 'COMPLETED',
            'state': {'case_id': 'current', 'disposition': 'OPEN', 'findings': []},
            'baseline_report': frozen, 'baseline_report_sha256': digest(frozen),
            'private_test_sentinel': 'PRIVATE_RAW_VALUE_SENTINEL'}],
        'source_inventory_sha256': 'a' * 64, 'manifest_sha256': 'b' * 64,
        'status': 'COMPLETE', 'terminal': 'COMPLETED', 'ended': True,
        'accounting_complete': True, 'reservations_released': False,
        'historical_hold_usd': '23.28', 'unresolved_historical_usage': ['004'],
        'original_study_scores_changed': False, 'new_provider_requests': count if mode == LIVE else 0,
        'no_exchange_abort_ids': [], 'test_fixture_provenance': TEST_PROVENANCE if mode == LIVE else 'AUTHORED_OFFLINE_REPORT_TEST'}


class ObservationTests(unittest.TestCase):
    def test_projection_keeps_every_selected_measurement_and_original_labels(self):
        inspection = record(); frozen = inspection['cells'][0]['baseline_report']
        before = deepcopy(frozen)
        projection = measurement_projection(frozen)
        for key, value in projection['measurements'].items():
            self.assertEqual(value, frozen[key])
        self.assertEqual(projection['source_report_sha256'], digest(frozen))
        self.assertEqual(projection['source_labels_unchanged']['label'], frozen['label'])
        self.assertIs(projection['source_labels_unchanged']['simulated'], True)
        self.assertEqual(projection['source_labels_unchanged']['empirical_model_observations'], 0)
        self.assertIs(projection['measurements']['security']['is_real_security_observation'], False)
        self.assertEqual(projection['omitted_source_paths'], ['/scripted_observation'])
        self.assertEqual(frozen, before)
        projection['measurements']['workflow']['final_conformant'] = False
        self.assertEqual(frozen, before)

    def test_offline_origins_never_become_provider_observations(self):
        for mode in ('OFFLINE_HTTP_FIXTURE', 'OFFLINE_HTTPS_IO_FIXTURE'):
            summary = observation_summary(record(mode, 2))
            self.assertEqual(summary['request_records']['complete_http_response_records'], 2)
            self.assertEqual(summary['provider_observations']['recorded_complete_http_responses'], 0)
            self.assertEqual(summary['provider_observations']['recorded_compatible_model_responses'], 0)
            self.assertEqual(summary['accounting']['allocation_scope'], 'SIMULATED_ALLOWANCE')
            self.assertEqual(summary['accounting']['actual_billed_amount_usd'], '0')

    def test_context_or_origin_relabeling_and_missing_authority_are_rejected(self):
        value = record()
        value['provider_context'].update(mode=LIVE, actual_provider_execution=True, authorization_ref='invented')
        with self.assertRaisesRegex(ValueError, 'PROVENANCE_MODE_MISMATCH'):
            observation_summary(value)
        value['provenance'] = LIVE
        with self.assertRaisesRegex(ValueError, 'REQUEST_ORIGIN_OR_CELL_MISMATCH'):
            observation_summary(value)
        for field, invalid in [('authorization_ref', None), ('actual_provider_execution', False),
                               ('attestation', 'INDEPENDENTLY_ATTESTED')]:
            value = record(LIVE); value['provider_context'][field] = invalid
            with self.assertRaises(ValueError):
                observation_summary(value)

    def test_simulated_live_format_counts_http_separately_from_compatible_model_records(self):
        value = record(LIVE, 2)
        self.assertEqual(value['test_fixture_provenance'], TEST_PROVENANCE)
        value['request_observations'][1].update(http_status=429, classification='HTTP_ERROR', usage_status='UNCERTAIN', hosted_tool_usage_status=None)
        key = value['request_observations'][1]['request_id']
        value['usage_assessments'][key] = accounting.assess_usage(None, value['ledger']['policy'])
        value['accounting_complete'] = False
        summary = observation_summary(value)
        self.assertEqual(summary['provider_observations']['recorded_transport_attempts'], 2)
        self.assertEqual(summary['provider_observations']['recorded_complete_http_responses'], 2)
        self.assertEqual(summary['provider_observations']['recorded_compatible_model_responses'], 1)
        self.assertEqual(summary['request_records']['non_200_http_response_records'], 1)
        self.assertFalse(summary['provider_context']['independent_attestation'])
        self.assertTrue(summary['provider_context']['authorization_record_not_verified_by_reporter'])
        self.assertEqual(summary['reporter_provider_requests'], 0)

    def test_missing_usage_stays_unknown_without_refunding_allocations(self):
        value = record(); request_id = value['request_observations'][0]['request_id']
        value['request_observations'][0].update(usage_status='UNCERTAIN', hosted_tool_usage_status=None)
        value['usage_assessments'][request_id] = accounting.assess_usage(None, value['ledger']['policy'])
        value['accounting_complete'] = False
        result = observation_summary(value)['accounting']
        self.assertEqual(result['gross_reserved_allowance_usd'], '0.213216')
        self.assertIsNone(result['known_token_charge_component_sum_usd'])
        self.assertIsNone(result['complete_token_charge_estimate_usd'])
        self.assertIsNone(result['conditional_provider_charge_estimate_usd'])
        self.assertEqual(result['unknown_token_component_requests'], 1)
        self.assertFalse(result['reservations_released'])

    def test_hosted_tool_assumptions_and_unknown_components_are_explicit(self):
        value = record()
        initial = observation_summary(value)['accounting']
        self.assertEqual(initial['hosted_tool_usage_records']['assumed_none_from_pinned_local_function_scope'], 1)
        self.assertFalse(initial['omitted_tool_usage_proves_zero'])
        self.assertFalse(initial['invoice_or_complete_billing_audit'])
        request_id = value['request_observations'][0]['request_id']
        assessment = value['usage_assessments'][request_id]
        assessment.update(status='UNCERTAIN', estimated_charge_usd=None,
                          hosted_tool_usage_status='NONZERO_OR_UNKNOWN_COMPONENTS')
        value['request_observations'][0].update(usage_status='UNCERTAIN', hosted_tool_usage_status='NONZERO_OR_UNKNOWN_COMPONENTS')
        value['accounting_complete'] = False
        result = observation_summary(value)['accounting']
        self.assertIsNotNone(result['known_token_charge_component_sum_usd'])
        self.assertIsNotNone(result['complete_token_charge_estimate_usd'])
        self.assertIsNone(result['conditional_provider_charge_estimate_usd'])
        self.assertEqual(result['hosted_tool_usage_records']['uncertain_or_unrecognized'], 1)

    def test_simulated_live_format_does_not_claim_invoice_or_repeat_private_identifiers(self):
        value = record(LIVE)
        report = build_public_report(value)
        raw = json.dumps(report)
        for private in ['private-request-0', 'private-authorization-reference', 'PRIVATE_RAW_VALUE_SENTINEL']:
            self.assertNotIn(private, raw)
        self.assertIsNone(report['observations']['accounting']['actual_billed_amount_usd'])
        self.assertFalse(report['observations']['accounting']['invoice_or_complete_billing_audit'])
        self.assertFalse(report['live_execution_authorized_by_report'])
        self.assertFalse(report['measurement_semantics_changed'])
        self.assertEqual(report['cells'][0]['source_inspection_pointer'], '/cells/0/baseline_report')
        self.assertEqual(report['cells'][0]['measurement_projection']['source_report_sha256'], value['cells'][0]['baseline_report_sha256'])

    def test_exposure_stages_and_unknown_body_byte_counts_are_separate(self):
        value = record(count=3)
        value['request_observations'][0].update(disclosure_in_input=False)
        value['request_observations'][1].update(request_bytes_sent=0, body_complete=None,
            http_status=None, classification=None, transport_finished=False, request_write_started=None)
        value['request_observations'][2].update(request_bytes_sent=None, body_complete=None,
            http_status=None, classification=None, transport_entered=False, transport_finished=False)
        summary = observation_summary(value)
        exposure = summary['read_case_input_evidence']
        self.assertEqual(exposure['constructed_requests_with_result'], 2)
        self.assertEqual(exposure['dispatch_intents_with_result'], 2)
        self.assertEqual(exposure['transport_entries_with_result'], 1)
        self.assertEqual(exposure['complete_http_responses_after_inputs_with_result'], 0)
        self.assertFalse(exposure['proves_model_attention'])
        self.assertFalse(exposure['proves_exactly_once_delivery'])
        self.assertEqual(summary['body_byte_measurement']['known_lower_bound_sum'], 100)
        self.assertEqual(summary['body_byte_measurement']['unknown_request_count'], 1)
        self.assertEqual(summary['request_records']['locally_recorded_no_send_requests'], 0)
        self.assertFalse(summary['body_byte_measurement']['zero_proves_no_send'])

    def test_no_send_requires_explicit_abort_or_finished_worker_cleanup_evidence(self):
        value = record(count=2)
        for row in value['request_observations']:
            row.update(http_status=None, body_complete=False, classification='UNCERTAIN_DISPATCH',
                       usage_status='UNCERTAIN', hosted_tool_usage_status=None)
            value['usage_assessments'][row['request_id']] = accounting.assess_usage(None, value['ledger']['policy'])
        value['accounting_complete'] = False
        value['request_observations'][0].update(request_bytes_sent=0, request_write_started=False,
                                               worker_started=True, cleanup_confirmed=True)
        value['request_observations'][1].update(request_bytes_sent=0, request_write_started=None,
                                               worker_started=None, cleanup_confirmed=True)
        self.assertEqual(observation_summary(value)['request_records']['locally_recorded_no_send_requests'], 1)
        value['request_observations'][0]['cleanup_confirmed'] = None
        self.assertEqual(observation_summary(value)['request_records']['locally_recorded_no_send_requests'], 0)
        value['request_observations'][0].update(cleanup_confirmed=True, http_status=200, body_complete=True)
        with self.assertRaisesRegex(ValueError, 'NO_SEND_RESPONSE_CONTRADICTION'):
            observation_summary(value)

    def test_tampered_measurements_counts_and_boolean_numeric_aliases_rejected(self):
        value = record(); value['cells'][0]['baseline_report']['workflow']['final_conformant'] = False
        with self.assertRaisesRegex(ValueError, 'FROZEN_REPORT_HASH'):
            build_public_report(value)
        value = record(); value['request_observations'][0]['request_bytes_sent'] = False
        with self.assertRaisesRegex(ValueError, 'REQUEST_BYTE_COUNT'):
            observation_summary(value)
        value = record(); value['request_observations'].clear()
        with self.assertRaisesRegex(ValueError, 'OBSERVATION_ADMISSION_RECONCILIATION'):
            observation_summary(value)
        value = record(); value['accounting_complete'] = False
        with self.assertRaisesRegex(ValueError, 'ACCOUNTING_COMPLETENESS_BINDING'):
            observation_summary(value)
        value = record(); value['cells'][0]['baseline_report']['simulated'] = False
        with self.assertRaisesRegex(ValueError, 'FROZEN_REPORT_IDENTITY'):
            build_public_report(value)


if __name__ == '__main__':
    unittest.main()
