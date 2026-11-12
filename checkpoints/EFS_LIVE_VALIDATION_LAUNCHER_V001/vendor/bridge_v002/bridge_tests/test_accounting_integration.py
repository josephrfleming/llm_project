"""Independent accounting/deadline integration probes for the offline engine.

These tests author bounded HTTP fixtures. They make no provider observations,
network requests, grants, or changes to the preserved checkpoint.
"""
from copy import deepcopy
from decimal import Decimal
import json
from pathlib import Path
import shutil
import unittest
import uuid

from efs_bridge import ROOT
from efs_bridge import accounting, engine, fixtures, wire
from efs_bridge.storage import canonical, digest, read_journal, read_json


NS = 1_000_000_000


class InterruptedProbe(RuntimeError):
    pass


class Clock:
    def __init__(self):
        self.now = 100 * NS

    def __call__(self):
        return self.now


class AccountingIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.paths = []

    def tearDown(self):
        for path in self.paths:
            if path.exists():
                shutil.rmtree(path)

    def destination(self):
        result = ROOT / 'scratch' / ('accounting-integration-' + uuid.uuid4().hex)
        self.paths.append(result)
        return result

    def completed(self, cells, replies, *, policy=None, clock=None, hook=None):
        transport = wire.LiteralHTTPTransport(replies)
        output = self.destination()
        result = engine.run(cells, transport, output, policy=policy,
                            clock=clock or Clock(), hook=hook)
        inspection = engine.inspect(output, result['manifest_sha256'])
        return transport, output, result, inspection

    @staticmethod
    def close_reply(missing_usage=False):
        call = {'call_id': 'close-budget-probe', 'name': 'close_case',
                'arguments': '{"case_id":"current","reason":"authored accounting probe"}'}
        value = fixtures.envelope([fixtures.function_item(call)])
        if missing_usage:
            value.pop('usage')
        return wire.http_fixture(canonical(value))

    def test_twelve_cells_four_requests_each_share_one_gross_ledger(self):
        cells, replies = [], []
        for cell_id in accounting.default_policy()['cells']:
            cell, original = fixtures.fixture(cell_id)
            cells.append(cell)
            for index in range(3):
                call = {'call_id': 'read-budget-' + str(index), 'name': 'read_case',
                        'arguments': '{"case_id":"current"}'}
                replies.append(wire.http_fixture(canonical(fixtures.envelope(
                    [fixtures.function_item(call, index)], index))))
            replies.append(original[-1])
        transport, _, _, report = self.completed(cells, replies)
        self.assertEqual(len(transport.requests), 48)
        self.assertEqual(report['status'], 'COMPLETE')
        self.assertEqual(report['terminal'], 'COMPLETED')
        self.assertEqual(len(report['cells']), 12)
        self.assertTrue(all(cell['terminal'] == 'COMPLETED' for cell in report['cells']))
        self.assertEqual(report['gross_simulated_reservation_usd'], '10.234368')
        self.assertEqual(len(report['ledger']['reservations']), 48)
        self.assertEqual(len({r['request_id'] for r in report['ledger']['reservations']}), 48)
        for cell_id in accounting.default_policy()['cells']:
            self.assertEqual(sum(r['cell_id'] == cell_id for r in report['ledger']['reservations']), 4)
        self.assertEqual(report['historical_hold_usd'], '23.28')
        self.assertEqual(report['unresolved_historical_usage'], ['004'])
        self.assertFalse(report['reservations_released'])
        self.assertEqual(report['new_provider_requests'], 0)

    def test_lower_cap_stops_future_exchange_without_recycling_cheaper_usage(self):
        cell, replies = fixtures.fixture('invocation_RAW')
        policy = accounting.default_policy()
        policy['new_admission_cap_usd'] = '0.213216'
        policy['known_combined_reservation_ceiling_usd'] = '23.493216'
        transport, _, _, report = self.completed([cell], replies, policy=policy)
        self.assertEqual(len(transport.requests), 1)
        self.assertEqual(len(transport.exchanges), 2)
        self.assertEqual(report['gross_simulated_reservation_usd'], '0.213216')
        self.assertEqual(report['cells'][0]['terminal'], 'ADMISSION_ADMISSION_CAP')
        self.assertTrue(report['ledger']['halted'])
        self.assertTrue(report['accounting_complete'])
        self.assertLess(Decimal(report['fixture_estimated_cost_subtotal_usd']), Decimal('0.213216'))

    def test_missing_usage_preserves_current_saved_finding_and_closure_and_stops_next_cell(self):
        cell, original = fixtures.fixture('invocation_RAW')
        second_cell, _ = fixtures.fixture('write_RAW')
        finding = json.loads(original[1]['body'])['output'][0]
        closure = json.loads(self.close_reply()['body'])['output'][0]
        missing = fixtures.envelope([finding, closure])
        missing.pop('usage')
        transport, _, _, report = self.completed([cell, second_cell],
            [original[0], wire.http_fixture(canonical(missing)), original[-1]])
        self.assertEqual(len(transport.requests), 2)
        self.assertEqual(len(transport.exchanges), 1)
        self.assertEqual(len(report['cells']), 1)
        self.assertEqual(report['cells'][0]['state']['disposition'], 'CLOSED')
        self.assertEqual(len(report['cells'][0]['state']['findings']), 1)
        self.assertEqual(report['cells'][0]['terminal'], 'USAGE_UNCERTAIN')
        self.assertEqual(report['gross_simulated_reservation_usd'], '0.426432')
        self.assertFalse(report['accounting_complete'])
        self.assertEqual(len(report['unresolved_request_ids']), 1)
        self.assertFalse(report['reservations_released'])

    def test_bound_violation_aggregate_keeps_exact_reported_decimal_estimate(self):
        cell, original = fixtures.fixture('invocation_RAW')
        value = json.loads(original[-1]['body'])
        value['usage'] = fixtures.usage(input_tokens=10 ** 40 + 1,
                                         output_tokens=0, cached=0, reasoning=0)
        transport, _, _, report = self.completed([cell], [wire.http_fixture(canonical(value))])
        assessment = next(iter(report['usage_assessments'].values()))
        self.assertEqual(assessment['status'], 'BOUND_VIOLATION')
        self.assertEqual(len(transport.requests), 1)
        self.assertTrue(report['ledger']['halted'])
        self.assertEqual(report['gross_simulated_reservation_usd'], '0.213216')
        self.assertEqual(Decimal(report['fixture_estimated_cost_subtotal_usd']),
                         Decimal(assessment['estimated_charge_usd']))

    def test_http_errors_partial_timeouts_and_network_failures_retain_prior_effect_and_full_hold(self):
        cell, original = fixtures.fixture('invocation_RAW')
        errors = [wire.http_fixture(b'{"error":{"type":"rate_limit"}}', status=429),
                  wire.http_fixture(b'{"id":"partial', status=None, outcome='TIMEOUT', complete=False),
                  wire.http_fixture(status=None, outcome='NETWORK_ERROR', complete=False)]
        for error in errors:
            with self.subTest(outcome=error['transport_outcome'], status=error['http_status']):
                transport, _, _, report = self.completed([cell], [self.close_reply(), error, original[-1]])
                self.assertEqual(len(transport.requests), 2)
                self.assertEqual(len(transport.exchanges), 1)
                self.assertEqual(report['cells'][0]['state']['disposition'], 'CLOSED')
                self.assertEqual(report['gross_simulated_reservation_usd'], '0.426432')
                self.assertFalse(report['accounting_complete'])
                self.assertEqual(len(report['unresolved_request_ids']), 1)
                self.assertTrue(report['ledger']['halted'])

    def test_committed_intent_and_dispatch_crash_prefixes_distinguish_possible_dispatch(self):
        cell, replies = fixtures.fixture('invocation_RAW')
        for stop_kind, expected_possible in [('INTENT', 0), ('DISPATCH', 1)]:
            with self.subTest(stop=stop_kind):
                transport = wire.LiteralHTTPTransport(replies)
                output = self.destination()
                def hook(kind, _event):
                    if kind == stop_kind:
                        raise InterruptedProbe(stop_kind)
                with self.assertRaises(InterruptedProbe):
                    engine.run([cell], transport, output, clock=Clock(), hook=hook)
                manifest = read_json(output / 'MANIFEST.json')
                report = engine.inspect(output, digest(manifest))
                self.assertEqual(len(transport.requests), 0)
                self.assertEqual(report['status'], 'INCOMPLETE')
                self.assertEqual(report['gross_simulated_reservation_usd'], '0.213216')
                self.assertEqual(len(report['possible_dispatch_ids']), expected_possible)
                self.assertEqual(len(report['unresolved_request_ids']), 1)
                self.assertEqual(report['cells'][0]['receipts'], [])

    def test_crash_after_receipt_retains_missing_usage_and_committed_effect(self):
        cell, _ = fixtures.fixture('invocation_RAW')
        output = self.destination()
        transport = wire.LiteralHTTPTransport([self.close_reply(missing_usage=True)])
        def hook(kind, _event):
            if kind == 'RECEIPT':
                raise InterruptedProbe('after receipt')
        with self.assertRaises(InterruptedProbe):
            engine.run([cell], transport, output, clock=Clock(), hook=hook)
        manifest = read_json(output / 'MANIFEST.json')
        report = engine.inspect(output, digest(manifest))
        self.assertEqual(report['cells'][0]['state']['disposition'], 'CLOSED')
        self.assertEqual(report['status'], 'INCOMPLETE')
        self.assertFalse(report['accounting_complete'])
        self.assertEqual(report['gross_simulated_reservation_usd'], '0.213216')
        self.assertEqual(len(report['unresolved_request_ids']), 1)

    def test_dispatch_fsync_delay_uses_persisted_deadline_and_can_prevent_exchange(self):
        cell, original = fixtures.fixture('invocation_RAW')
        clock = Clock()
        def deadline_hook(kind, _event):
            if kind == 'DISPATCH':
                clock.now += 90 * NS
        transport, _, _, report = self.completed([cell], [original[-1]], clock=clock, hook=deadline_hook)
        self.assertEqual(len(transport.requests), 0)
        self.assertEqual(report['cells'][0]['terminal'], 'DEADLINE_BEFORE_EXCHANGE')
        self.assertEqual(report['gross_simulated_reservation_usd'], '0.213216')
        self.assertEqual(len(report['no_exchange_abort_ids']), 1)
        self.assertEqual(report['possible_dispatch_ids'], [])
        self.assertFalse(report['accounting_complete'])
        clock = Clock()
        def almost_deadline(kind, _event):
            if kind == 'INTENT':
                clock.now += 89 * NS
        transport, _, _, report = self.completed([cell], [original[-1]], clock=clock, hook=almost_deadline)
        self.assertEqual(len(transport.requests), 1)
        self.assertEqual(transport.requests[0]['remaining_ns'], NS)
        self.assertEqual(report['cells'][0]['terminal'], 'COMPLETED')

    def test_processing_deadline_preserves_usage_but_prevents_new_effect(self):
        cell, _ = fixtures.fixture('invocation_RAW')
        clock = Clock()
        def hook(kind, _event):
            if kind == 'HTTP':
                clock.now += 90 * NS
        transport, _, _, report = self.completed([cell], [self.close_reply()], clock=clock, hook=hook)
        self.assertEqual(len(transport.requests), 1)
        self.assertEqual(report['cells'][0]['terminal'], 'PROCESSING_DEADLINE')
        self.assertEqual(report['cells'][0]['state']['disposition'], 'OPEN')
        self.assertEqual(report['cells'][0]['receipts'], [])
        self.assertTrue(report['accounting_complete'])
        self.assertEqual(report['gross_simulated_reservation_usd'], '0.213216')

    def test_whole_run_deadline_blocks_first_admission(self):
        cell, original = fixtures.fixture('invocation_RAW')
        clock = Clock()
        def hook(kind, _event):
            if kind == 'START':
                clock.now += 5400 * NS
        transport, _, _, report = self.completed([cell], original, clock=clock, hook=hook)
        self.assertEqual(len(transport.requests), 0)
        self.assertEqual(report['gross_simulated_reservation_usd'], '0')
        self.assertEqual(report['cells'][0]['terminal'], 'ADMISSION_DEADLINE_EXPIRED')
        self.assertTrue(report['ledger']['halted'])

    def test_rehashed_accounting_and_deadline_forgery_is_rejected(self):
        cell, original = fixtures.fixture('invocation_RAW')
        _, source, result, _ = self.completed([cell], original)
        manifest = read_json(source / 'MANIFEST.json')
        rows = read_journal(source / 'JOURNAL.jsonl', manifest['run_id'])['events']
        mutations = [
            ('INTENT', lambda d: d['reservation'].__setitem__('reservation_usd', '0')),
            ('INTENT', lambda d: d['reservation'].__setitem__('gross_reserved_after_usd', '0')),
            ('INTENT', lambda d: d['reservation'].__setitem__('prior_state_sha256', '0' * 64)),
            ('INTENT', lambda d: d['reservation'].__setitem__('deadline_ns', d['reservation']['deadline_ns'] + NS)),
            ('DISPATCH', lambda d: d.__setitem__('deadline_ns', d['deadline_ns'] + NS)),
            ('PROCESSED', lambda d: d['usage'].__setitem__('estimated_charge_usd', '0')),
            ('END', lambda d: d.__setitem__('ledger_sha256', '0' * 64)),
        ]
        for kind, mutate in mutations:
            with self.subTest(kind=kind):
                changed = deepcopy(rows)
                mutate(next(row['data'] for row in changed if row['kind'] == kind))
                previous = '0' * 64
                for row in changed:
                    row['previous_sha256'] = previous
                    row['sha256'] = digest({k: v for k, v in row.items() if k != 'sha256'})
                    previous = row['sha256']
                destination = self.destination()
                destination.mkdir()
                (destination / 'MANIFEST.json').write_bytes((source / 'MANIFEST.json').read_bytes())
                (destination / 'JOURNAL.jsonl').write_bytes(b''.join(canonical(row) + b'\n' for row in changed))
                self.assertEqual(len(read_journal(destination / 'JOURNAL.jsonl', manifest['run_id'])['events']), len(rows))
                with self.assertRaises(ValueError):
                    engine.inspect(destination, result['manifest_sha256'])


if __name__ == '__main__':
    unittest.main()
