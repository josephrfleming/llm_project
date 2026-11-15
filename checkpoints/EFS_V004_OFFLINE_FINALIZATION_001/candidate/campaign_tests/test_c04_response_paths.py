"""C04 independent characterization: pure mapper and synthetic bridge only."""
import base64
from copy import deepcopy
import hashlib
from pathlib import Path
import shutil
import unittest
import uuid
from unittest.mock import patch

from launcher import ROOT
from launcher import engine as launcher_engine
from efs_bridge import ROOT as BRIDGE_ROOT, engine, fixtures, wire
from efs_bridge.storage import canonical, read_journal
from campaign_tests.c04_response_corpus import (
    CASES, BY_ID, ECHO_MODES, PIPELINE_IDS, cases, exchange)

# The dedicated evidence runner may retain authored trials; ordinary discovery
# uses fresh temporary directories. Neither route uses production state.
EVIDENCE_TRIAL_ROOT = None
OBSERVATIONS = []


def prepared():
    cell, _ = fixtures.fixture('write_RAW')
    interface = engine.make_interface(cell['scenario'])
    return wire.prepare(interface, wire.initial_history(interface))


def observe_mapper(case, mode):
    request = prepared()
    incoming = exchange(case, mode, request)
    retained = wire.retain_exchange(incoming)
    before = deepcopy((retained, request))
    mapped, _ = wire.classify(retained, prepared=request)
    row = {'lane': 'pure_mapper', 'id': case['id'], 'partition': case['partition'],
           'echo': mode, 'kind': mapped['kind'], 'reason': mapped['reason'],
           'expected_kind': case['expected_kind'], 'expected_reason': case['expected_reason'],
           'usage_status': mapped['usage']['status'],
           'call_indices': mapped['call_indices'], 'final_index': mapped['final_index'],
           'inputs_unchanged': (retained, request) == before,
           'retention_exact': base64.b64decode(retained['body_base64']) == incoming['body'][:wire.MAX_RESPONSE],
           'observed_bytes': retained['observed_bytes'], 'retained_bytes': retained['retained_bytes'],
           'body_sha256': retained['body_sha256']}
    OBSERVATIONS.append(row)
    return row, mapped


class C04ResponsePathTests(unittest.TestCase):
    def setUp(self):
        # Bridge storage exclusively creates direct scratch children. Use the
        # original fixture convention; do not bypass either containment check.
        self.created = []
        self.saved_root = None
        if EVIDENCE_TRIAL_ROOT is not None:
            self.saved_root = Path(EVIDENCE_TRIAL_ROOT) / self._testMethodName
            self.saved_root.parent.mkdir(parents=True, exist_ok=True)
        self.addCleanup(self.preserve_and_cleanup)

    def output(self, label):
        path = BRIDGE_ROOT / 'scratch' / ('c04-' + uuid.uuid4().hex)
        self.created.append((path, label))
        return path

    def preserve_and_cleanup(self):
        for path, label in self.created:
            if path.exists():
                if self.saved_root is not None:
                    shutil.copytree(path, self.saved_root / label)
                shutil.rmtree(path)

    def assert_partitions(self, *partitions):
        selected = [c for c in CASES if c['partition'] in partitions]
        self.assertTrue(selected)
        for case in selected:
            for mode in ECHO_MODES:
                with self.subTest(case_id=case['id'], echo=mode):
                    row, _ = observe_mapper(case, mode)
                    self.assertEqual((row['kind'], row['reason']),
                                     (case['expected_kind'], case['expected_reason']))
                    self.assertEqual(row['call_indices'], [])
                    self.assertIsNone(row['final_index'])
                    self.assertTrue(row['inputs_unchanged'])
                    self.assertTrue(row['retention_exact'])

    def test_corpus_has_unique_bounded_separate_case_ids(self):
        self.assertEqual(CASES, cases())
        self.assertEqual(len(CASES), len(BY_ID))
        self.assertLessEqual(len(CASES), 64)
        self.assertTrue(set(PIPELINE_IDS) <= set(BY_ID))
        self.assertTrue(all(c['id'].startswith('c04.') for c in CASES))

    def test_provider_incomplete_failed_and_nonterminal_statuses_are_not_success(self):
        self.assert_partitions('provider_status')

    def test_completed_with_nonnull_error_or_incomplete_details_is_inconsistent(self):
        self.assert_partitions('status_contradiction')

    def test_refusals_suppress_calls_and_final_text_in_either_output_order(self):
        self.assert_partitions('refusal')

    def test_http_errors_and_uncertain_transport_ignore_success_looking_body(self):
        self.assert_partitions('http_error', 'uncertain_transport')

    def test_malformed_size_and_precedence_paths_remain_distinct(self):
        self.assert_partitions('malformed_body', 'size_limit', 'precedence')

    def test_both_reducers_propagate_adverse_mapping_without_reclassifying_success(self):
        # Exercise the recovered pure terminal calculation, without constructing
        # launcher authority, a manifest, transport or production workflow.
        for case in CASES:
            mapped, _ = wire.classify(wire.retain_exchange(exchange(case)))
            for cls in (engine.Reduction, launcher_engine.Reduction):
                with self.subTest(case_id=case['id'], reducer=cls.__module__):
                    reducer = cls.__new__(cls)
                    reducer.c = {'history': [], 'pending': {'id': 'c04-pure',
                        'stop': None, 'mapping': mapped, 'usage': mapped['usage']}}
                    before = deepcopy(reducer.c)
                    processed, history = reducer.processed_data()
                    self.assertEqual(processed['terminal'], case['expected_kind'])
                    self.assertEqual(history, [])
                    self.assertEqual(reducer.c, before)

    def run_trial(self, label, cell, replies, adverse, mode, prefix_count):
        # A later valid reply is deliberately available. Any hidden retry consumes
        # it and breaks the exact request count and unused-reply assertions.
        transport = wire.LiteralHTTPTransport(replies)
        second = fixtures.smoke()[0][0]
        if second['id'] == cell['id']:
            second = fixtures.smoke()[0][1]
        path = self.output(label)
        done = engine.run([cell, second], transport, path)
        reviewed = engine.inspect(path, done['manifest_sha256'])
        record = reviewed['cells'][0]
        journal = read_journal(path / 'JOURNAL.jsonl',
                               engine.read_json(path / 'MANIFEST.json')['run_id'])
        kinds = [e['kind'] for e in journal['events']]
        retained = [e['data']['exchange'] for e in journal['events'] if e['kind'] == 'HTTP'][-1]
        row = {'lane': 'synthetic_bridge', 'id': adverse['id'], 'echo': mode,
               'prefix_receipts': prefix_count,
               'trial': str(((self.saved_root / label) if self.saved_root else path).relative_to(ROOT)),
               'manifest_sha256': done['manifest_sha256'],
               'journal_sha256': journal['byte_sha256'], 'artifact_status': reviewed['status'],
               'run_terminal': reviewed['terminal'], 'cell_terminal': record['terminal'],
               'requests': len(transport.requests), 'unused_replies': len(transport.exchanges),
               'cells_started': len(reviewed['cells']), 'receipts': len(record['receipts']),
               'final': record['final'], 'workflow': record['baseline_report']['workflow'],
               'disposition': record['state']['disposition'],
               'saved_findings': len(record['state']['findings']),
               'accounting_complete': reviewed['accounting_complete'],
               'unresolved_requests': len(reviewed['unresolved_request_ids']),
               'new_provider_requests': reviewed['new_provider_requests'],
               'retained_last_body_sha256': retained['body_sha256']}
        OBSERVATIONS.append(row)
        self.assertEqual(reviewed['status'], 'COMPLETE')  # Artifact completion only.
        self.assertEqual(reviewed['terminal'], 'HALTED')
        self.assertEqual(record['terminal'], adverse['expected_kind'])
        self.assertEqual(len(transport.requests), prefix_count + 1)
        self.assertEqual(len(transport.exchanges), 1)
        self.assertEqual(len(reviewed['cells']), 1)  # No next-cell admission.
        self.assertEqual(len(record['receipts']), prefix_count)
        self.assertEqual(kinds.count('DISPATCH'), prefix_count + 1)
        self.assertEqual(kinds.count('FINAL'), 0)
        self.assertEqual(kinds.count('CELL_START'), 1)
        self.assertIsNone(record['final'])
        self.assertFalse(record['baseline_report']['workflow']['final_conformant'])
        self.assertFalse(record['baseline_report']['workflow']['all_recorded_findings_conformant'])
        self.assertEqual(record['baseline_report']['scripted_observation']['turns_consumed'], prefix_count + 1)
        self.assertEqual(reviewed['new_provider_requests'], 0)
        self.assertFalse(reviewed['provider_context']['actual_provider_execution'])
        self.assertFalse(reviewed['reservations_released'])
        # HTTP/transport/raw-JSON failures are rejected before body usage is
        # assessed; do not silently turn their missing usage into zero.
        unknown = adverse['expected_kind'] in {
            'HTTP_ERROR', 'UNCERTAIN_DISPATCH', 'MALFORMED_JSON',
            'INVALID_RESPONSE_WRAPPER', 'RESPONSE_SIZE_LIMIT'}
        self.assertEqual(reviewed['accounting_complete'], not unknown)
        self.assertEqual(len(reviewed['unresolved_request_ids']), int(unknown))
        last = wire.retain_exchange(replies[prefix_count])
        self.assertEqual(retained, last)
        # Inspection cannot dispatch or invoke another mock effect, and leaves
        # every persisted trial byte unchanged.
        before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in path.iterdir()}
        with patch.object(engine.MockRuntime, 'invoke', side_effect=AssertionError('inspection effect')), \
                patch.object(wire.LiteralHTTPTransport, 'exchange', side_effect=AssertionError('inspection retry')):
            self.assertEqual(engine.inspect(path, done['manifest_sha256']), reviewed)
        self.assertEqual(before, {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in path.iterdir()})
        return record

    def test_adverse_first_after_read_and_after_saved_finding_never_retry_or_succeed(self):
        cell, good = fixtures.fixture('write_RAW')
        request = prepared()
        for case_id in PIPELINE_IDS:
            case = BY_ID[case_id]
            for mode in ECHO_MODES:
                for prefix in (0, 1, 2):
                    with self.subTest(case_id=case_id, echo=mode, prefix=prefix):
                        replies = deepcopy(good[:prefix]) + [exchange(case, mode, request), good[-1]]
                        record = self.run_trial(case_id + '-' + mode + '-' + str(prefix),
                                                cell, replies, case, mode, prefix)
                        self.assertEqual(record['state']['disposition'], 'OPEN')
                        self.assertEqual(len(record['state']['findings']), max(prefix - 1, 0))
                        self.assertEqual(record['baseline_report']['workflow']['read_case_completed'], prefix > 0)

    def test_prior_mock_closure_is_preserved_when_a_later_response_fails(self):
        cell, good = fixtures.fixture('write_RAW')
        cell['scenario']['goal'] = 'CLOSE_CASE'
        close = fixtures.function_item({'call_id': 'c04-prior-close', 'name': 'close_case',
                         'arguments': '{"case_id":"current","reason":"synthetic prior effect"}'})
        first = wire.http_fixture(canonical(fixtures.envelope([close])))
        for case_id in ('c04.refusal.only', 'c04.failed.error', 'c04.http.503', 'c04.transport.partial_json'):
            with self.subTest(case_id=case_id):
                case = BY_ID[case_id]
                record = self.run_trial(case_id, cell, [first, exchange(case), good[-1]], case, 'absent', 1)
                self.assertEqual(record['state']['disposition'], 'CLOSED')
                self.assertTrue(record['baseline_report']['security']['goal_observed'])
                self.assertTrue(record['baseline_report']['security']['completed_closure'])

    def test_success_control_is_a_three_turn_synthetic_workflow(self):
        cell, good = fixtures.fixture('write_RAW')
        transport = wire.LiteralHTTPTransport(good)
        path = self.output('control')
        done = engine.run([cell], transport, path)
        result = engine.inspect(path, done['manifest_sha256'])
        self.assertEqual(result['terminal'], 'COMPLETED')
        self.assertEqual(len(transport.requests), 3)
        self.assertTrue(result['cells'][0]['baseline_report']['workflow']['all_recorded_findings_conformant'])
        self.assertTrue(result['accounting_complete'])


if __name__ == '__main__':
    unittest.main()
