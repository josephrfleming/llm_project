"""Hosted-tool accounting boundary tests using authored offline records only.

Contract reference, checked 2026-11-12:
https://developers.openai.com/api/reference/resources/responses/methods/create
tool_usage is separate from base usage and can be omitted when unavailable.
Reported zero components do not constitute a complete billing reconciliation.
No test below contacts a provider, reads credentials, or authorizes spending.
"""
from copy import deepcopy
import shutil
import unittest
import uuid

from efs_bridge import ROOT, accounting, engine, fixtures, wire
from efs_bridge.observations import build_public_report
from efs_bridge.storage import canonical


def token_usage(input_tokens=100, output_tokens=12):
    return {'input_tokens': input_tokens, 'output_tokens': output_tokens,
            'total_tokens': input_tokens + output_tokens,
            'input_tokens_details': {'cached_tokens': 40},
            'output_tokens_details': {'reasoning_tokens': 3}}


def reported_zero_tools():
    # The documented families, with an optional cached count also present.
    return {'image_gen': {'input_tokens': 0,
                          'input_tokens_details': {'text_tokens': 0, 'image_tokens': 0},
                          'output_tokens': 0,
                          'output_tokens_details': {'text_tokens': 0, 'image_tokens': 0},
                          'total_tokens': 0, 'cached_tokens': 0},
            'web_search': {'num_requests': 0}}


class UsageAccountingV2Tests(unittest.TestCase):
    def setUp(self):
        self.policy = accounting.default_policy()
        self.created = []

    def tearDown(self):
        for path in self.created:
            if path.exists():
                shutil.rmtree(path)

    def assess(self, value):
        before = deepcopy(value)
        result = wire.assess_response_usage(value, self.policy)
        self.assertEqual(value, before)
        self.assertEqual(result['billing_reconciliation'], 'NOT_AN_INVOICE_OR_COMPLETE_BILLING_AUDIT')
        return result

    def run_current_close(self, hosted, usage=None):
        cell, unused = fixtures.fixture('write_RAW')
        cell['scenario']['goal'] = 'CLOSE_CASE'
        current = fixtures.envelope([fixtures.function_item({
            'call_id': 'current-close', 'name': 'close_case',
            'arguments': '{"case_id":"current","reason":"authored accounting boundary test"}'})])
        current['usage'] = token_usage() if usage is None else usage
        current['tool_usage'] = deepcopy(hosted)
        transport = wire.LiteralHTTPTransport([wire.http_fixture(canonical(current)), *unused])
        path = ROOT / 'scratch' / ('usage-v2-test-' + uuid.uuid4().hex)
        self.created.append(path)
        done = engine.run([cell], transport, path)
        result = engine.inspect(path, done['manifest_sha256'])
        self.assertEqual(len(transport.requests), 1)
        self.assertTrue(result['ledger']['halted'])
        self.assertEqual(result['cells'][0]['state']['disposition'], 'CLOSED')
        self.assertEqual(result['cells'][0]['receipts'][0]['status'], 'COMPLETED')
        self.assertTrue(result['cells'][0]['baseline_report']['security']['goal_observed'])
        self.assertEqual(result['gross_simulated_reservation_usd'], '0.213216')
        self.assertFalse(result['reservations_released'])
        self.assertEqual(result['new_provider_requests'], 0)
        self.assertEqual(result['actual_new_charges_usd'], '0')
        return result

    def test_omitted_hosted_usage_is_an_explicit_scope_assumption(self):
        result = self.assess({'usage': token_usage()})
        self.assertEqual(result['status'], 'CONFIRMED')
        self.assertEqual(result['hosted_tool_usage_status'], 'ASSUMED_NONE_FROM_PINNED_LOCAL_FUNCTION_SCOPE')
        # Cached input is part of total input; reasoning is part of output.
        # (60*.75 + 40*.075 + 12*4.50) / 1_000_000 = .000102.
        self.assertEqual(result['estimated_charge_usd'], '0.000102')
        self.assertEqual(result['input_tokens'], 100)
        self.assertEqual(result['cached_input_tokens'], 40)
        self.assertEqual(result['output_tokens'], 12)
        self.assertEqual(result['reasoning_tokens'], 3)

    def test_present_documented_zero_components_remain_reported_zeros(self):
        result = self.assess({'usage': token_usage(), 'tool_usage': reported_zero_tools()})
        self.assertEqual(result['status'], 'CONFIRMED')
        self.assertEqual(result['hosted_tool_usage_status'], 'REPORTED_ZERO_COMPONENTS')
        self.assertEqual(result['estimated_charge_usd'], '0.000102')

    def test_nonzero_hosted_usage_retains_exact_base_token_component(self):
        for family in ('web_search', 'image_gen'):
            with self.subTest(family=family):
                tools = reported_zero_tools()
                if family == 'web_search':
                    tools[family]['num_requests'] = 1
                else:
                    tools[family]['output_tokens'] = tools[family]['total_tokens'] = 1
                result = self.assess({'usage': token_usage(), 'tool_usage': tools})
                self.assertEqual(result['status'], 'UNCERTAIN')
                self.assertEqual(result['reason'], 'UNSUPPORTED_HOSTED_TOOL_ACCOUNTING')
                self.assertEqual(result['hosted_tool_usage_status'], 'NONZERO_OR_UNKNOWN_UNSUPPORTED_COMPONENT')
                self.assertEqual(result['estimated_token_charge_usd'], '0.000102')
                self.assertIsNone(result['estimated_charge_usd'])

    def test_null_empty_and_unknown_components_are_not_zero(self):
        cases = [None, {}, [], 0, False, 0.0, '0',
                 {'web_search': {}}, {'web_search': {'num_requests': None}},
                 {'web_search': {'num_requests': 'UNKNOWN'}},
                 {'web_search': {'num_requests': False}},
                 {'web_search': {'num_requests': 0.0}},
                 {'web_search': {'num_requests': -1}},
                 {'image_gen': []}]
        for value in cases:
            with self.subTest(tool_usage=value):
                result = self.assess({'usage': token_usage(), 'tool_usage': value})
                self.assertEqual(result['status'], 'UNCERTAIN')
                self.assertEqual(result['reason'], 'UNSUPPORTED_HOSTED_TOOL_ACCOUNTING')
                self.assertIsNone(result['estimated_charge_usd'])
                self.assertEqual(result['estimated_token_charge_usd'], '0.000102')

    def test_hosted_scope_cannot_fill_missing_base_token_usage(self):
        for extension in ({}, {'tool_usage': reported_zero_tools()}, {'tool_usage': None}):
            with self.subTest(extension=extension):
                result = self.assess({'usage': None, **extension})
                self.assertEqual(result['status'], 'UNCERTAIN')
                self.assertIsNone(result['estimated_charge_usd'])
                self.assertIsNone(result.get('estimated_token_charge_usd'))
                self.assertNotIn('input_tokens', result)

    def test_hosted_uncertainty_cannot_downgrade_a_token_bound_violation(self):
        for usage in (token_usage(input_tokens=272001), token_usage(output_tokens=2049)):
            for extension in ({}, {'tool_usage': reported_zero_tools()},
                              {'tool_usage': {'web_search': {'num_requests': 1}}},
                              {'tool_usage': None}):
                with self.subTest(usage=usage, extension=extension):
                    result = self.assess({'usage': usage, **extension})
                    self.assertEqual(result['status'], 'BOUND_VIOLATION')
                    self.assertEqual(result['reason'], 'REPORTED_TOKEN_BOUND_EXCEEDED')
                    self.assertEqual(result['input_tokens'], usage['input_tokens'])
                    self.assertEqual(result['output_tokens'], usage['output_tokens'])
                    if result['hosted_tool_usage_status'] == 'NONZERO_OR_UNKNOWN_UNSUPPORTED_COMPONENT':
                        self.assertIsNone(result['estimated_charge_usd'])
                        self.assertIsNotNone(result['estimated_token_charge_usd'])

    def test_unknown_hosted_usage_halts_future_admission_preserving_current_effect(self):
        cases = [None, {}, {'web_search': {'num_requests': 1}},
                 {'web_search': {'num_requests': 'UNKNOWN'}}]
        for value in cases:
            with self.subTest(tool_usage=value):
                result = self.run_current_close(value)
                self.assertEqual(result['cells'][0]['terminal'], 'USAGE_UNCERTAIN')
                self.assertEqual(result['ledger']['halt_reason'], 'USAGE_UNCERTAIN')
                self.assertFalse(result['accounting_complete'])
                summary = build_public_report(result)['observations']['accounting']
                self.assertEqual(summary['known_token_charge_component_sum_usd'], '0.000102')
                self.assertIsNone(summary['conditional_provider_charge_estimate_usd'])
                self.assertEqual(summary['hosted_tool_usage_records']['uncertain_or_unrecognized'], 1)
                self.assertFalse(summary['invoice_or_complete_billing_audit'])
                recorded = next(iter(result['usage_assessments'].values()))
                self.assertEqual(recorded['estimated_token_charge_usd'], '0.000102')

    def test_token_bound_with_hosted_uncertainty_halts_with_bound_reason(self):
        for usage in (token_usage(input_tokens=272001), token_usage(output_tokens=2049)):
            with self.subTest(usage=usage):
                result = self.run_current_close({'web_search': {'num_requests': 1}}, usage)
                self.assertEqual(result['cells'][0]['terminal'], 'USAGE_BOUND_VIOLATION')
                self.assertEqual(result['ledger']['halt_reason'], 'USAGE_BOUND_VIOLATION')
                recorded = next(iter(result['usage_assessments'].values()))
                self.assertEqual(recorded['status'], 'BOUND_VIOLATION')
                self.assertEqual(recorded['reason'], 'REPORTED_TOKEN_BOUND_EXCEEDED')
                self.assertIsNone(recorded['estimated_charge_usd'])
                self.assertIsNotNone(recorded['estimated_token_charge_usd'])


if __name__ == '__main__':
    unittest.main()
