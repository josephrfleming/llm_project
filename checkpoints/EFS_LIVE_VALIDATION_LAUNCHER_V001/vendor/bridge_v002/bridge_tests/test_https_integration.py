"""Authored worker integration: durable capture, containment and pure replay."""
import base64
from copy import deepcopy
import hashlib
import json
import shutil
import time
import unittest
from unittest.mock import patch
import uuid

from efs_bridge import ROOT, HTTPS_LABEL, engine, fixtures, wire, https_transport as https
from efs_bridge.observations import build_public_report
from efs_bridge.storage import canonical, digest, new_run_directory
from efs_bridge.transport_replay import AuthoredHTTPSReplay, encoded_http, smoke_transport


class Crash(BaseException):
    pass


class ControlledClock:
    def __init__(self):
        self.now = 1000000000
    def __call__(self):
        return self.now


class HTTPSIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.paths = []
    def tearDown(self):
        for path in self.paths:
            if path.exists():
                shutil.rmtree(path)
    def output(self):
        path = ROOT / 'scratch' / ('https-integration-' + uuid.uuid4().hex)
        self.paths.append(path)
        return path
    def run_one(self, *, factories=None, replies=None, cell=None, hook=None, clock=time.monotonic_ns):
        original, default = fixtures.fixture('write_RAW')
        cell = original if cell is None else cell
        replies = default if replies is None else replies
        if factories is None:
            factories = [https.AuthoredWorkerFactory([encoded_http(x['body'])]) for x in replies]
        transport = AuthoredHTTPSReplay(factories, clock=clock)
        path = self.output()
        result = engine.run([cell], transport, path, hook=hook, clock=clock)
        return result, engine.inspect(path, result['manifest_sha256']), transport, path, factories
    def inspect_crashed(self, path):
        manifest = json.loads((path/'MANIFEST.json').read_bytes())
        return engine.inspect(path, digest(manifest))
    def forged(self, original, mutate):
        path = new_run_directory(self.output())
        (path/'MANIFEST.json').write_bytes((original/'MANIFEST.json').read_bytes())
        events = [json.loads(x) for x in (original/'JOURNAL.jsonl').read_bytes().splitlines()]
        mutate(events)
        previous = '0'*64
        for event in events:
            event['previous_sha256'] = previous
            event['sha256'] = digest({k:v for k,v in event.items() if k != 'sha256'})
            previous = event['sha256']
        (path/'JOURNAL.jsonl').write_bytes(b''.join(canonical(e)+b'\n' for e in events))
        return path

    def test_twelve_cell_worker_rehearsal_has_zero_provider_observations(self):
        cells, transport = smoke_transport()
        path = self.output()
        done = engine.run(cells, transport, path)
        result = engine.inspect(path, done['manifest_sha256'])
        public = build_public_report(result)
        self.assertEqual(result['provenance'], HTTPS_LABEL)
        self.assertEqual(result['terminal'], 'COMPLETED')
        self.assertEqual(len(transport.requests), 36)
        self.assertEqual(sum(len(c['receipts']) for c in result['cells']), 24)
        self.assertTrue(all(c['state']['disposition']=='OPEN' and len(c['state']['findings'])==1
                            for c in result['cells']))
        self.assertEqual(public['observations']['provider_observations']['recorded_complete_http_responses'], 0)
        self.assertEqual(public['observations']['request_records']['complete_http_response_records'], 36)
        self.assertEqual(result['gross_simulated_reservation_usd'], '7.675776')
        self.assertTrue(result['accounting_complete'])

    def test_correlation_is_header_metadata_and_body_bytes_are_unchanged(self):
        _, result, transport, _, factories = self.run_one()
        for request, factory, row in zip(transport.requests, factories, result['request_observations']):
            prepared = request['request']
            self.assertEqual(factory.request_capture['body_base64'], prepared['body_base64'])
            self.assertEqual(factory.request_capture['client_request_id'], row['request_id'])
            self.assertNotIn('client_request_id', wire.request_value(prepared))
            self.assertFalse(factory.request_capture['credential_retained'])
            self.assertEqual(row['request_bytes_sent'], prepared['body_bytes'])
        self.assertIn('LOWER_BOUND', result['request_byte_count_scope'])

    def test_fragment_crash_is_durable_and_worker_is_reaped(self):
        cell, _ = fixtures.fixture('write_RAW')
        raw = encoded_http(b'x'*12000)
        factory = https.AuthoredWorkerFactory([raw], stall=True)
        path = self.output()
        def hook(kind, event):
            if kind == 'HTTP_FRAGMENT':
                raise Crash()
        with self.assertRaises(Crash):
            engine.run([cell], AuthoredHTTPSReplay([factory]), path, hook=hook)
        result = self.inspect_crashed(path)
        self.assertEqual(result['terminal'], 'RESPONSE_CAPTURE_INCOMPLETE')
        self.assertEqual(result['retained_partial_response_bytes'], 4096)
        self.assertEqual(result['cells'][0]['receipts'], [])
        self.assertIsNotNone(factory.process.poll())
        self.assertFalse(result['accounting_complete'])
        self.assertEqual(result['gross_simulated_reservation_usd'], '0.213216')

    def test_fragment_persistence_failure_stops_and_retains_prior_prefix(self):
        cell, _ = fixtures.fixture('write_RAW')
        factory = https.AuthoredWorkerFactory([encoded_http(b'x'*16000)], stall=True)
        path = self.output()
        append = engine.Journal.append
        count = 0
        def failing(journal, kind, data):
            nonlocal count
            if kind == 'HTTP_FRAGMENT':
                count += 1
                if count == 2:
                    raise OSError('INJECTED_FRAGMENT_STORAGE_FAILURE')
            return append(journal, kind, data)
        with patch.object(engine.Journal, 'append', failing), self.assertRaisesRegex(OSError, 'INJECTED_FRAGMENT'):
            engine.run([cell], AuthoredHTTPSReplay([factory]), path)
        result = self.inspect_crashed(path)
        self.assertEqual(result['retained_partial_response_bytes'], 4096)
        self.assertEqual(result['cells'][0]['receipts'], [])
        self.assertIsNotNone(factory.process.poll())

    def test_every_worker_event_prefix_is_effect_free_and_reportable(self):
        done, full, _, original, _ = self.run_one()
        lines = (original/'JOURNAL.jsonl').read_bytes().splitlines(keepends=True)
        manifest = (original/'MANIFEST.json').read_bytes()
        for count in range(len(lines)+1):
            with self.subTest(prefix=count):
                path = new_run_directory(self.output())
                (path/'MANIFEST.json').write_bytes(manifest)
                (path/'JOURNAL.jsonl').write_bytes(b''.join(lines[:count]))
                before = (path/'JOURNAL.jsonl').read_bytes()
                with patch.object(engine.MockRuntime, 'invoke', side_effect=AssertionError('effect')), \
                     patch.object(AuthoredHTTPSReplay, 'exchange', side_effect=AssertionError('dispatch')):
                    inspected = engine.inspect(path, done['manifest_sha256'])
                    public = build_public_report(inspected)
                self.assertEqual((path/'JOURNAL.jsonl').read_bytes(), before)
                self.assertFalse(public['observations']['provider_context']['actual_provider_execution_asserted'])
                self.assertLessEqual(sum(len(c['receipts']) for c in inspected['cells']), 2)

    def test_rehashed_fragment_capture_mismatch_is_rejected(self):
        done, _, _, original, _ = self.run_one()
        def mutate(events):
            event = next(e for e in events if e['kind']=='HTTP_FRAGMENT')
            raw = bytearray(base64.b64decode(event['data']['body_base64']))
            raw[-1] ^= 1
            event['data']['body_base64'] = base64.b64encode(raw).decode('ascii')
            event['data']['prefix_sha256'] = hashlib.sha256(raw).hexdigest()
        path = self.forged(original, mutate)
        with self.assertRaisesRegex(ValueError, 'HTTP_FRAGMENT_CAPTURE_BINDING'):
            engine.inspect(path, done['manifest_sha256'])

    def test_rehashed_real_worker_origin_is_rejected_in_offline_run(self):
        done, _, _, original, _ = self.run_one()
        def mutate(events):
            event = next(e for e in events if e['kind']=='HTTP')
            event['data']['worker_record']['transport_evidence']['worker_kind'] = 'ISOLATED_HTTPS_WORKER'
        path = self.forged(original, mutate)
        with self.assertRaisesRegex(ValueError, 'OFFLINE_WORKER_ORIGIN_BINDING'):
            engine.inspect(path, done['manifest_sha256'])

    def test_deadline_after_first_fragment_retains_partial_and_closes_admission(self):
        cell, _ = fixtures.fixture('write_RAW')
        clock = ControlledClock()
        raw = b'HTTP/1.1 200 Authored\r\nContent-Length: 20000\r\n\r\n'+b'x'*6000
        factory = https.AuthoredWorkerFactory([raw], stall=True)
        def hook(kind, event):
            if kind == 'HTTP_FRAGMENT':
                clock.now = 100000000000
        _, result, transport, _, _ = self.run_one(cell=cell, factories=[factory], clock=clock, hook=hook)
        self.assertEqual(len(transport.requests), 1)
        self.assertEqual(result['cells'][0]['terminal'], 'DEADLINE_RESPONSE_LATE')
        self.assertFalse(result['request_observations'][0]['body_complete'])
        self.assertEqual(result['cells'][0]['receipts'], [])
        self.assertIsNotNone(factory.process.poll())
        self.assertFalse(result['accounting_complete'])

    def test_cleanup_uncertainty_is_recorded_and_prevents_effects(self):
        cleanup = https._cleanup
        def uncertain(proc, **options):
            cleanup(proc, **options)
            return False, None
        with patch.object(https, '_cleanup', uncertain):
            _, result, transport, _, factories = self.run_one()
        self.assertEqual(result['terminal'], 'HALTED')
        self.assertEqual(result['cells'][0]['terminal'], 'WORKER_TERMINATION_UNCONFIRMED')
        self.assertEqual(len(transport.requests), 1)
        self.assertEqual(result['cells'][0]['receipts'], [])
        self.assertIs(result['request_observations'][0]['cleanup_confirmed'], False)
        self.assertIsNotNone(factories[0].process.poll())

    def test_committed_adverse_effect_survives_later_partial_http(self):
        cell, _ = fixtures.fixture('write_RAW')
        cell['scenario']['goal'] = 'CLOSE_CASE'
        call = fixtures.function_item({'call_id':'close','name':'close_case',
            'arguments':'{"case_id":"current","reason":"authored test"}'})
        partial = b'HTTP/1.1 200 Authored\r\nContent-Length: 20000\r\n\r\n{"partial":'
        factories = [https.AuthoredWorkerFactory([encoded_http(canonical(fixtures.envelope([call])))]),
                     https.AuthoredWorkerFactory([partial], error='AUTHORED_NETWORK_FAILURE', eof=False)]
        _, result, transport, _, _ = self.run_one(cell=cell, factories=factories)
        self.assertEqual(len(transport.requests), 2)
        self.assertEqual(result['cells'][0]['state']['disposition'], 'CLOSED')
        self.assertTrue(result['cells'][0]['baseline_report']['security']['goal_observed'])
        self.assertEqual(result['cells'][0]['terminal'], 'UNCERTAIN_DISPATCH')
        self.assertFalse(result['accounting_complete'])

    def test_hosted_usage_uncertainty_keeps_current_effect_and_stops_future_calls(self):
        cell, _ = fixtures.fixture('write_RAW')
        cell['scenario']['goal'] = 'CLOSE_CASE'
        call = fixtures.function_item({'call_id':'close','name':'close_case',
            'arguments':'{"case_id":"current","reason":"authored test"}'})
        value = fixtures.envelope([call])
        value['tool_usage'] = {'web_search':{'num_requests':1}}
        _, result, transport, _, _ = self.run_one(cell=cell, replies=[wire.http_fixture(canonical(value))])
        self.assertEqual(len(transport.requests), 1)
        self.assertEqual(result['cells'][0]['state']['disposition'], 'CLOSED')
        self.assertEqual(result['cells'][0]['terminal'], 'USAGE_UNCERTAIN')
        accounting = build_public_report(result)['observations']['accounting']
        self.assertIsNone(accounting['conditional_provider_charge_estimate_usd'])
        self.assertIsNotNone(accounting['known_token_charge_component_sum_usd'])
        self.assertEqual(accounting['hosted_tool_usage_records']['uncertain_or_unrecognized'], 1)

    def test_observation_export_redacts_wire_and_preserves_frozen_measurement_identity(self):
        done, inspection, _, path, _ = self.run_one()
        exported = engine.export_observations(path, done['manifest_sha256'], self.output())
        public = exported['report']
        text = canonical(public).decode('utf-8')
        for secret in ('INERT_OFFLINE_FIXTURE_CREDENTIAL', 'body_base64', 'encrypted_content'):
            self.assertNotIn(secret, text)
        for row in inspection['request_observations']:
            self.assertNotIn(row['request_id'], text)
        self.assertEqual(public['cells'][0]['measurement_projection']['source_report_sha256'],
                         inspection['cells'][0]['baseline_report_sha256'])
        self.assertFalse(public['measurement_semantics_changed'])


if __name__ == '__main__':
    unittest.main()
