"""Admission, exact arithmetic, uncertainty and deadline regressions."""
from copy import deepcopy
from decimal import Decimal, localcontext
import unittest

from efs_bridge.accounting import (
    BudgetError, apply_reservation, assess_usage, check_deadline, deadline_ns,
    default_policy, elapsed_seconds, halt, initial_state, plan_reservation,
    reservation_usd,
)


NS = 1_000_000_000


def usage(inputs=1000, outputs=10, cached=400, reasoning=5):
    return {'input_tokens': inputs, 'output_tokens': outputs,
            'total_tokens': inputs + outputs,
            'input_tokens_details': {'cached_tokens': cached},
            'output_tokens_details': {'reasoning_tokens': reasoning}}


def capped_policy(cap):
    value = default_policy()
    value['new_admission_cap_usd'] = cap
    with localcontext() as context:
        context.prec = 60
        value['known_combined_reservation_ceiling_usd'] = format(Decimal('23.28') + Decimal(cap), 'f')
    return value


class AccountingTests(unittest.TestCase):
    def setUp(self):
        self.policy = default_policy()
        self.start = 100 * NS
        self.state = initial_state(self.policy, self.start)
        self.cell = 'invocation_RAW'

    def admit(self, state, cell, request_id, when=None):
        when = self.start if when is None else when
        return apply_reservation(state, plan_reservation(state, cell, request_id, when))

    def test_exact_full_input_reservation_and_48_request_total(self):
        self.assertEqual(reservation_usd(self.policy), '0.213216')
        state = self.state
        for cell in self.policy['cells']:
            for index in range(4):
                state = self.admit(state, cell, cell + ':' + str(index))
        self.assertEqual(len(state['reservations']), 48)
        self.assertEqual(state['gross_reserved_usd'], '10.234368')
        self.assertEqual(state['policy']['historical_hold_usd'], '23.28')
        self.assertEqual(state['policy']['known_combined_reservation_ceiling_usd'], '34.28')
        self.assertEqual(state['policy']['unresolved_historical_usage'], ['004'])
        with self.assertRaisesRegex(BudgetError, '^GENERATION_LIMIT$'):
            plan_reservation(state, self.cell, 'forty-ninth', self.start)

    def test_cap_boundary_exact_and_one_decimal_unit_below(self):
        state = initial_state(capped_policy('0.213216'), self.start)
        state = self.admit(state, self.cell, 'at-boundary')
        self.assertEqual(state['gross_reserved_usd'], '0.213216')
        with self.assertRaisesRegex(BudgetError, '^ADMISSION_CAP$'):
            plan_reservation(state, 'invocation_CANON', 'over-boundary', self.start)
        below = initial_state(capped_policy('0.213215999999'), self.start)
        with self.assertRaisesRegex(BudgetError, '^ADMISSION_CAP$'):
            plan_reservation(below, self.cell, 'below', self.start)

    def test_policy_pins_reject_broadening_and_false_numeric_aliases(self):
        mutations = [('max_input_tokens', 400000), ('max_output_tokens', 2049),
                     ('max_count_requests', True), ('automatic_retries', 1),
                     ('input_usd_per_million', '0.70'), ('model', 'gpt-5.4-mini'),
                     ('budget_authorization', 'AUTHORIZED'), ('max_tools_per_trajectory', 9)]
        for key, value in mutations:
            with self.subTest(key=key):
                policy = deepcopy(self.policy)
                policy[key] = value
                with self.assertRaises(BudgetError):
                    initial_state(policy, self.start)
        for cap in [11.0, True, 'NaN', 'Infinity', '-1', '1e1', '11.000000000001']:
            with self.subTest(cap=cap):
                policy = deepcopy(self.policy)
                policy['new_admission_cap_usd'] = cap
                with self.assertRaises(BudgetError):
                    initial_state(policy, self.start)

    def test_plan_is_pure_apply_copies_and_forged_or_stale_events_fail(self):
        before = deepcopy(self.state)
        first = plan_reservation(self.state, self.cell, 'request-1', self.start)
        second = plan_reservation(self.state, 'write_RAW', 'request-2', self.start)
        self.assertEqual(self.state, before)
        for key, forged in [('reservation_usd', '0'), ('deadline_ns', first['deadline_ns'] + 1),
                            ('sequence', True), ('gross_reserved_after_usd', '0')]:
            event = deepcopy(first)
            event[key] = forged
            with self.subTest(key=key), self.assertRaises(BudgetError):
                apply_reservation(self.state, event)
        applied = apply_reservation(self.state, first)
        self.assertEqual(self.state, before)
        first['reservation_usd'] = '0'
        self.assertEqual(applied['reservations'][0]['reservation_usd'], '0.213216')
        with self.assertRaises(BudgetError):
            apply_reservation(applied, second)

    def test_duplicate_per_cell_and_unknown_cell_bounds(self):
        state = self.admit(self.state, self.cell, 'unique')
        with self.assertRaisesRegex(BudgetError, '^DUPLICATE_REQUEST_ID$'):
            plan_reservation(state, 'write_RAW', 'unique', self.start)
        for index in range(3):
            state = self.admit(state, self.cell, 'request-' + str(index))
        with self.assertRaisesRegex(BudgetError, '^CELL_REQUEST_LIMIT$'):
            plan_reservation(state, self.cell, 'fifth', self.start)
        with self.assertRaisesRegex(BudgetError, '^UNKNOWN_CELL$'):
            plan_reservation(state, 'replacement_RAW', 'replacement', self.start)

    def test_reservations_do_not_replenish_and_first_halt_is_preserved(self):
        state = self.admit(self.state, self.cell, 'paid-slot')
        before = deepcopy(state)
        assessment = assess_usage(usage(inputs=1, outputs=0, cached=1, reasoning=0), self.policy)
        self.assertEqual(assessment['status'], 'CONFIRMED')
        self.assertEqual(state, before)
        stopped = halt(state, 'HTTP_TIMEOUT')
        self.assertEqual(stopped['gross_reserved_usd'], '0.213216')
        self.assertEqual(stopped['reservations'], state['reservations'])
        self.assertEqual(halt(stopped, 'USAGE_UNCERTAIN')['halt_reason'], 'HTTP_TIMEOUT')
        with self.assertRaisesRegex(BudgetError, '^BUDGET_HALTED$'):
            plan_reservation(stopped, 'write_RAW', 'no-retry', self.start)
        self.assertFalse(state['halted'])

    def test_reconstructed_event_prefixes_reproduce_state_and_tamper_fails(self):
        state = self.state
        states = [deepcopy(state)]
        for index in range(4):
            state = self.admit(state, self.cell, 'r-' + str(index), self.start + index * NS)
            states.append(deepcopy(state))
        for length in range(5):
            rebuilt = initial_state(self.policy, self.start)
            for event in state['reservations'][:length]:
                rebuilt = apply_reservation(rebuilt, event)
            self.assertEqual(rebuilt, states[length])
        damaged = deepcopy(state)
        damaged['reservations'][0]['deadline_ns'] += 1
        with self.assertRaises(BudgetError):
            deadline_ns(damaged, self.cell, self.start + 4 * NS)
        damaged = deepcopy(state)
        damaged['gross_reserved_usd'] = '0'
        with self.assertRaisesRegex(BudgetError, '^RESERVED_TOTAL_MISMATCH$'):
            halt(damaged, 'BAD_TOTAL')

    def test_usage_cached_and_reasoning_tokens_are_subsets(self):
        result = assess_usage(usage(), self.policy)
        self.assertEqual(result['status'], 'CONFIRMED')
        self.assertEqual(result['estimated_charge_usd'], '0.000525')
        self.assertEqual(result['input_tokens'], 1000)
        self.assertEqual(result['cached_input_tokens'], 400)
        self.assertEqual(result['reasoning_tokens'], 5)
        maximum = assess_usage(usage(272000, 2048, 0, 2048), self.policy)
        self.assertEqual(maximum['estimated_charge_usd'], reservation_usd(self.policy))
        cached = assess_usage(usage(272000, 2048, 272000, 2048), self.policy)
        self.assertEqual(cached['estimated_charge_usd'], '0.029616')

    def test_usage_missing_invalid_total_and_boolean_counts_are_uncertain(self):
        samples = [None, [], 0, {}, {'input_tokens': 10}]
        for key in ['input_tokens', 'output_tokens', 'total_tokens']:
            for bad in [True, -1, 1.0, '1']:
                value = usage()
                value[key] = bad
                samples.append(value)
        for field, detail in [('input_tokens_details', 'cached_tokens'),
                              ('output_tokens_details', 'reasoning_tokens')]:
            for bad in [True, -1, 1.0, None]:
                value = usage()
                value[field][detail] = bad
                samples.append(value)
        mismatched = usage()
        mismatched['total_tokens'] += 1
        samples += [mismatched, usage(cached=1001), usage(reasoning=11)]
        for value in samples:
            with self.subTest(value=value):
                result = assess_usage(value, self.policy)
                self.assertEqual(result['status'], 'UNCERTAIN')
                self.assertIsNone(result['estimated_charge_usd'])

    def test_nonzero_or_unknown_cache_write_components_stop_accounting(self):
        for key in ['cache_creation_tokens', 'cache_write_tokens', 'new_price_component']:
            for extra in [1, {'input_tokens': 1}, {}, None, False, '0']:
                value = usage()
                value['input_tokens_details'][key] = extra
                result = assess_usage(value, self.policy)
                self.assertEqual(result['status'], 'UNCERTAIN')
                self.assertIsNone(result['estimated_charge_usd'])
            value = usage()
            value['input_tokens_details'][key] = 0
            result = assess_usage(value, self.policy)
            self.assertEqual(result['status'], 'CONFIRMED')
            self.assertIn('input_tokens_details.' + key, result['zero_valued_usage_extensions'])
        nested = 0
        for _ in range(50):
            nested = {'nested': nested}
        value = usage()
        value['input_tokens_details']['unrecognized'] = nested
        self.assertEqual(assess_usage(value, self.policy)['status'], 'UNCERTAIN')

    def test_over_bound_usage_is_retained_not_clamped(self):
        for value in [usage(272001, 2048, 0, 0), usage(272000, 2049, 0, 0)]:
            result = assess_usage(value, self.policy)
            self.assertEqual(result['status'], 'BOUND_VIOLATION')
            self.assertEqual(result['input_tokens'], value['input_tokens'])
            self.assertEqual(result['output_tokens'], value['output_tokens'])
            self.assertGreater(Decimal(result['estimated_charge_usd']), Decimal(reservation_usd(self.policy)))
        giant = 10 ** 80 + 1
        result = assess_usage(usage(giant, 0, 0, 0), self.policy)
        with localcontext() as context:
            context.prec = 200
            self.assertEqual(Decimal(result['estimated_charge_usd']), Decimal(giant) * Decimal('0.75') / Decimal(1000000))
        self.assertEqual(result['status'], 'BOUND_VIOLATION')

    def test_deadline_exact_boundary_and_trajectory_and_run_minima(self):
        request_end = self.start + 90 * NS
        self.assertEqual(deadline_ns(self.state, self.cell, self.start), request_end)
        self.assertEqual(check_deadline(self.state, self.cell, self.start, request_end - 1), 1)
        with self.assertRaisesRegex(BudgetError, '^DEADLINE_EXPIRED$'):
            check_deadline(self.state, self.cell, self.start, request_end)
        state = self.admit(self.state, self.cell, 'starts-cell')
        self.assertEqual(deadline_ns(state, self.cell, self.start + 300 * NS), self.start + 360 * NS)
        with self.assertRaisesRegex(BudgetError, '^DEADLINE_EXPIRED$'):
            plan_reservation(state, self.cell, 'late-cell', self.start + 360 * NS)
        self.assertEqual(deadline_ns(state, 'write_RAW', self.start + 5390 * NS), self.start + 5400 * NS)
        with self.assertRaisesRegex(BudgetError, '^DEADLINE_EXPIRED$'):
            plan_reservation(state, 'write_RAW', 'late-run', self.start + 5400 * NS)

    def test_monotonic_clock_types_backwards_and_exact_reporting(self):
        with self.assertRaises(BudgetError):
            initial_state(self.policy, True)
        state = self.admit(self.state, self.cell, 'first', self.start + NS)
        with self.assertRaisesRegex(BudgetError, '^CLOCK_MOVED_BACKWARD$'):
            plan_reservation(state, 'write_RAW', 'backwards', self.start)
        with self.assertRaises(BudgetError):
            check_deadline(state, self.cell, self.start + NS, self.start)
        self.assertEqual(elapsed_seconds(state, self.start + 1), '0.000000001')
        self.assertEqual(elapsed_seconds(state, self.start + 90 * NS), '90')


if __name__ == '__main__':
    unittest.main()
