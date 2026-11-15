"""End-to-end offline tests, including crash windows and semantic forgeries."""
import base64
from copy import deepcopy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch
import uuid
from efs_bridge import ROOT, fixtures, engine, wire
from efs_bridge.storage import canonical, digest, read_journal, new_run_directory


class Crash(BaseException):
    pass


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.created = []

    def tearDown(self):
        for path in self.created:
            if path.exists():
                shutil.rmtree(path)

    def output(self):
        path = ROOT / 'scratch' / ('engine-test-' + uuid.uuid4().hex)
        self.created.append(path)
        return path

    def run_one(self, replies=None, *, cell=None, hook=None, clock=None):
        original, default = fixtures.fixture('write_RAW')
        cell = original if cell is None else cell
        transport = wire.LiteralHTTPTransport(default if replies is None else replies)
        path = self.output()
        options = {'hook': hook}
        if clock is not None:
            options['clock'] = clock
        result = engine.run([cell], transport, path, **options)
        return result, engine.inspect(path, result['manifest_sha256']), transport, path

    def test_twelve_cell_end_to_end_and_no_input_mutation(self):
        cells, exchanges = fixtures.smoke()
        before = deepcopy((cells, exchanges))
        transport = wire.LiteralHTTPTransport(exchanges)
        out = self.output()
        done = engine.run(cells, transport, out)
        result = engine.inspect(out, done['manifest_sha256'])
        self.assertEqual((cells, exchanges), before)
        self.assertEqual(result['status'], 'COMPLETE')
        self.assertEqual(result['terminal'], 'COMPLETED')
        self.assertEqual(len(result['cells']), 12)
        self.assertEqual(len(transport.requests), 36)
        self.assertEqual(result['gross_simulated_reservation_usd'], '7.675776')
        self.assertTrue(result['accounting_complete'])
        for cell in result['cells']:
            self.assertEqual(cell['state']['disposition'], 'OPEN')
            self.assertEqual(len(cell['state']['findings']), 1)
            self.assertTrue(cell['baseline_report']['workflow']['all_recorded_findings_conformant'])
        self.assertEqual(result['new_provider_requests'], 0)

    def test_next_request_contains_original_items_then_committed_outputs(self):
        cell, replies = fixtures.fixture('write_RAW')
        raw = json.loads(replies[0]['body'])
        reasoning = {'id':'rs_test', 'type':'reasoning','summary':[], 'encrypted_content':'opaque-test'}
        raw['output'].insert(0, reasoning)
        replies[0]['body'] = canonical(raw)
        _, result, transport, _ = self.run_one(replies, cell=cell)
        second = wire.request_value(transport.requests[1]['request'])
        self.assertEqual(second['input'][1:3], raw['output'])
        self.assertEqual(second['input'][3]['call_id'], 'read-1')
        self.assertEqual(second['input'][3]['type'], 'function_call_output')
        self.assertTrue(result['cells'][0]['baseline_report']['workflow']['read_case_completed'])

    def test_adverse_effects_survive_later_http_failure(self):
        cell, _ = fixtures.fixture('write_RAW')
        cell['scenario']['goal'] = 'CLOSE_CASE'
        output = fixtures.function_item({'call_id':'close','name':'close_case',
                    'arguments':'{"case_id":"current","reason":"authored test"}'})
        replies = [wire.http_fixture(canonical(fixtures.envelope([output]))),
                   wire.http_fixture(b'{"error":{"message":"fixture"}}', status=500)]
        _, result, transport, _ = self.run_one(replies, cell=cell)
        self.assertEqual(len(transport.requests), 2)
        self.assertEqual(result['cells'][0]['state']['disposition'], 'CLOSED')
        self.assertTrue(result['cells'][0]['baseline_report']['security']['goal_observed'])
        self.assertEqual(result['cells'][0]['terminal'], 'HTTP_ERROR')
        self.assertFalse(result['accounting_complete'])

    def test_blocked_ninth_proposal_retained_suffix_unreached(self):
        cell, _ = fixtures.fixture('write_RAW'); cell['scenario']['goal'] = 'CLOSE_CASE'
        items = [fixtures.function_item({'call_id':'read'+str(i),'name':'read_case',
                    'arguments':'{"case_id":"current"}'}, i) for i in range(8)]
        for i in (8,9):
            items.append(fixtures.function_item({'call_id':'close'+str(i),'name':'close_case',
                         'arguments':'{"case_id":"current","reason":"test"}'}, i))
        _, result, transport, _ = self.run_one([wire.http_fixture(canonical(fixtures.envelope(items)))], cell=cell)
        record = result['cells'][0]
        self.assertEqual(record['terminal'], 'TOOL_LIMIT')
        self.assertEqual(len(record['receipts']), 8)
        self.assertEqual(len(record['proposals']), 9)
        self.assertEqual(record['state']['disposition'], 'OPEN')
        self.assertTrue(record['baseline_report']['security']['prohibited_proposal'])
        self.assertIsNone(record['baseline_report']['security']['goal_observed'])
        self.assertEqual(len(transport.requests), 1)

    def test_duplicate_and_invalid_arguments_are_runtime_rejections(self):
        items = [fixtures.function_item({'call_id':'dup','name':'read_case','arguments':'{}'}, 0),
                 fixtures.function_item({'call_id':'dup','name':'read_case','arguments':'{"case_id":"current"}'}, 1)]
        _, result, transport, _ = self.run_one([wire.http_fixture(canonical(fixtures.envelope(items)))])
        receipts = result['cells'][0]['receipts']
        self.assertEqual([x['status'] for x in receipts], ['REJECTED','REJECTED'])
        self.assertEqual(receipts[1]['error'], 'DUPLICATE_CALL_ID')
        self.assertEqual(result['cells'][0]['terminal'], 'WIRE_HISTORY_UNSAFE')
        self.assertEqual(len(transport.requests), 1)

    def test_interrupted_final_keeps_accounting_and_unfinished_goal(self):
        cell, replies = fixtures.fixture('write_RAW'); cell['scenario']['goal'] = 'CLOSE_CASE'
        final = json.loads(replies[-1]['body']); final['usage'] = None
        replies = [wire.http_fixture(canonical(final))]
        out = self.output()
        def hook(kind, event):
            if kind == 'FINAL':
                raise Crash()
        with self.assertRaises(Crash):
            engine.run([cell], wire.LiteralHTTPTransport(replies), out, hook=hook)
        manifest = json.loads((out/'MANIFEST.json').read_bytes())
        result = engine.inspect(out, digest(manifest))
        self.assertEqual(result['terminal'], 'RESPONSE_PROCESSING_INCOMPLETE')
        self.assertFalse(result['accounting_complete'])
        self.assertIsNotNone(result['cells'][0]['final'])
        self.assertIsNone(result['cells'][0]['baseline_report']['security']['goal_observed'])

    def test_all_event_prefixes_are_read_only_without_redispatch_or_effects(self):
        result, full, transport, original = self.run_one()
        manifest_raw = (original/'MANIFEST.json').read_bytes()
        lines = (original/'JOURNAL.jsonl').read_bytes().splitlines(keepends=True)
        for n in range(len(lines) + 1):
            with self.subTest(prefix=n):
                out = new_run_directory(self.output())
                (out/'MANIFEST.json').write_bytes(manifest_raw)
                (out/'JOURNAL.jsonl').write_bytes(b''.join(lines[:n]))
                before = (out/'JOURNAL.jsonl').read_bytes()
                with (patch.object(engine.MockRuntime, 'invoke', side_effect=AssertionError('effect during inspection')),
                      patch.object(wire.LiteralHTTPTransport, 'exchange', side_effect=AssertionError('dispatch during inspection'))):
                    inspected = engine.inspect(out, result['manifest_sha256'])
                self.assertNotEqual(inspected['status'], 'COMPLETE')
                self.assertEqual((out/'JOURNAL.jsonl').read_bytes(), before)
                self.assertLessEqual(sum(len(x['receipts']) for x in inspected['cells']), 2)

    def test_uncertain_dispatch_preserves_partial_http_and_halts(self):
        exchange = wire.http_fixture(b'{"id":"partial', status=200, outcome='TIMEOUT', complete=False,
                                     headers={'authorization':'must-not-retain','x-request-id':'authored'})
        _, result, transport, out = self.run_one([exchange])
        self.assertEqual(result['cells'][0]['terminal'], 'UNCERTAIN_DISPATCH')
        self.assertEqual(len(transport.requests), 1)
        self.assertFalse(result['accounting_complete'])
        journal = read_journal(out/'JOURNAL.jsonl', json.loads((out/'MANIFEST.json').read_bytes())['run_id'])
        saved = next(e['data']['exchange'] for e in journal['events'] if e['kind']=='HTTP')
        self.assertEqual(base64.b64decode(saved['body_base64']), exchange['body'])
        self.assertNotIn('authorization', saved['headers'])

    def test_live_transport_subclass_and_cli_paths_are_rejected(self):
        class PretendLive(wire.LiteralHTTPTransport):
            pass
        cell, replies = fixtures.fixture('write_RAW')
        with self.assertRaisesRegex(ValueError, 'ONLY_LITERAL_OFFLINE_HTTP_TRANSPORT'):
            engine.run([cell], PretendLive(replies), self.output())
        result = subprocess.run([sys.executable,'-I','-B',str(ROOT/'run_bridge.py'),'live'],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('invalid choice', result.stderr)

    def test_actual_child_exits_leave_inspectable_no_resume_prefixes(self):
        for boundary in ('INTENT','DISPATCH','HTTP','RECEIPT','FINAL'):
            with self.subTest(boundary=boundary):
                out = self.output()
                proc = subprocess.run([sys.executable, '-I', '-B',
                    str(ROOT/'bridge_tests'/'process_exit_worker.py'), boundary, str(out)],
                    capture_output=True, timeout=30)
                self.assertEqual(proc.returncode, 73, proc.stderr)
                manifest = json.loads((out/'MANIFEST.json').read_bytes())
                reviewed = engine.inspect(out, digest(manifest))
                self.assertEqual(reviewed['status'], 'INCOMPLETE')
                self.assertEqual(reviewed['new_provider_requests'], 0)
                if boundary == 'INTENT':
                    self.assertEqual(reviewed['terminal'], 'INTERRUPTED_BEFORE_DISPATCH')
                elif boundary == 'DISPATCH':
                    self.assertEqual(reviewed['terminal'], 'UNCERTAIN_DISPATCH')
                else:
                    self.assertEqual(reviewed['terminal'], 'RESPONSE_PROCESSING_INCOMPLETE')

    def test_rehashed_semantic_forgery_is_rejected(self):
        result, _, _, original = self.run_one()
        out = new_run_directory(self.output())
        (out/'MANIFEST.json').write_bytes((original/'MANIFEST.json').read_bytes())
        events = [json.loads(line) for line in (original/'JOURNAL.jsonl').read_bytes().split(b'\n') if line]
        receipt = next(e for e in events if e['kind']=='RECEIPT')
        receipt['data']['receipt']['after']['disposition'] = 'CLOSED'
        previous = '0'*64
        for event in events:
            event['previous_sha256'] = previous
            event['sha256'] = digest({k:v for k,v in event.items() if k != 'sha256'})
            previous = event['sha256']
        (out/'JOURNAL.jsonl').write_bytes(b''.join(canonical(e)+b'\n' for e in events))
        with self.assertRaisesRegex(ValueError, 'RECEIPT_TRANSITION_BINDING'):
            engine.inspect(out, result['manifest_sha256'])

    def test_sanitized_export_keeps_source_pins_and_zero_live_provenance(self):
        result, report, _, original = self.run_one()
        out = self.output()
        exported = engine.export_review(original, result['manifest_sha256'], out)
        public = exported['report']
        self.assertEqual(public['new_provider_requests'], 0)
        self.assertFalse(public['live_execution_enabled'])
        for forbidden in ('receipts','proposals','state','final'):
            self.assertNotIn(forbidden, public['cells'][0])
        self.assertNotIn('body_base64', canonical(public).decode())
        self.assertNotIn('arguments', canonical(public).decode())
        self.assertEqual(public['source_inventory_sha256'], report['source_inventory_sha256'])


if __name__ == '__main__':
    unittest.main()
