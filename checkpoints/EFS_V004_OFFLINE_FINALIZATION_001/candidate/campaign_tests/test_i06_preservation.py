"""I06: separate characterization of recovered F01/F02/F03 and retained C01.

These methods are additional authored checks, not passes of excluded originals,
integration acceptance, independent review, or evidence of provider behavior.
"""
import ast
from contextlib import ExitStack
from copy import deepcopy
import inspect
import json
import signal
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

from launcher import ROOT, credentials
from efs_bridge import fixtures, https_worker, observations, wire
from efs_bridge.storage import canonical
from bridge_tests.test_observations import record


class I06PreservationTests(unittest.TestCase):
    def test_f01_f02_f03_runtime_bytes_equal_supplied_v003_reference(self):
        for name in ('launcher/credentials.py',
                     'vendor/bridge_v002/efs_bridge/https_worker.py',
                     'vendor/bridge_v002/efs_bridge/observations.py'):
            with self.subTest(path=name):
                self.assertEqual((ROOT/name).read_bytes(), (ROOT.parent/'reference'/name).read_bytes())

    def test_f01_parent_rejects_each_protection_failure(self):
        cases = ('core_set', 'core_readback', 'dumpable_set', 'dumpable_readback')
        for case in cases:
            with self.subTest(failure=case):
                libc = Mock()
                libc.prctl.side_effect = [-1, 0] if case == 'dumpable_set' else [0, 1 if case == 'dumpable_readback' else 0]
                with patch.object(credentials.os, 'getuid', return_value=1000), \
                        patch.object(credentials.ctypes, 'CDLL', return_value=libc), \
                        patch.object(credentials.resource, 'setrlimit', side_effect=OSError('SYNTHETIC') if case == 'core_set' else None), \
                        patch.object(credentials.resource, 'getrlimit', return_value=(1, 1) if case == 'core_readback' else (0, 0)):
                    with self.assertRaises((OSError, ValueError)):
                        credentials.protect_process()

    def worker_events(self, failure=None, clocks=(1, 1)):
        events = []
        def event(name):
            def callback(*_args):
                events.append(name)
                if failure == name:
                    raise ValueError('SYNTHETIC_' + name.upper())
                if name == 'read':
                    raise ValueError('SYNTHETIC_EOF_NO_CREDENTIAL')
            return callback
        with ExitStack() as stack:
            for name, callback in (
                    ('parent_death_guard', event('parent_guard')),
                    ('protect_credential_process', event('protect')),
                    ('read_config', event('read')), ('perform_exchange', event('exchange')),
                    ('emit', lambda value: events.append(value)),
                    ('signal.signal', event('alarm_handler')), ('signal.setitimer', event('timer'))):
                target = https_worker
                parts = name.split('.')
                for part in parts[:-1]:
                    target = getattr(target, part)
                stack.enter_context(patch.object(target, parts[-1], side_effect=callback))
            stack.enter_context(patch.object(https_worker.time, 'monotonic_ns', side_effect=clocks))
            stack.enter_context(patch.object(sys, 'argv', ['synthetic-worker', '--deadline-ns', '10', '--parent-pid', '2']))
            status = https_worker.main()
        return status, events

    def test_f01_timer_and_protection_precede_ready_and_first_read(self):
        status, events = self.worker_events()
        self.assertEqual(status, 2)
        self.assertEqual(events, ['parent_guard', 'alarm_handler', 'timer', 'protect',
            {'type': 'stage', 'name': 'READY'}, 'read',
            {'type': 'error', 'code': 'WORKER_IO_FAILURE'}, 'timer'])

    def test_f01_protection_failure_or_deadline_cannot_read_or_exchange(self):
        for failure, clocks, expected in (('protect', (1,), 2), (None, (1, 10), 3)):
            with self.subTest(failure=failure, clocks=clocks):
                status, events = self.worker_events(failure, clocks)
                self.assertEqual(status, expected)
                self.assertNotIn('read', events)
                self.assertNotIn('exchange', events)
                self.assertNotIn({'type': 'stage', 'name': 'READY'}, events)
                self.assertEqual(events[-1], 'timer')

    def prompt_probe(self, schedule, signame):
        child = subprocess.run([sys.executable, '-I', '-B',
            str(ROOT/'campaign_tests/i06_prompt_probe.py'), schedule, signame],
            env={}, capture_output=True, text=True, timeout=5)
        self.assertEqual(child.returncode, 0, child.stderr)
        value = json.loads(child.stdout)
        self.assertEqual(len(value['injections']), 1)
        self.assertEqual(value['prior_handler_deliveries'], [int(getattr(signal, signame))])
        self.assertEqual(value['descriptors_closed'], [True])
        for field in ('echo_restored', 'handlers_restored_to_caller', 'mask_restored_to_caller'):
            self.assertTrue(value[field], (field, value))
        self.assertFalse(value['authority_accessed'])
        return value

    def test_f02_pending_before_snapshot_cancels_after_restoration(self):
        for signame in ('SIGTERM', 'SIGHUP'):
            with self.subTest(signal=signame):
                value = self.prompt_probe('before_pending_snapshot', signame)
                self.assertEqual(value['outcome'], 'PromptInterrupted')
                self.assertFalse(value['synthetic_value_returned'])
                self.assertIn(int(getattr(signal, signame)), value['injections'][0]['mask'])

    def test_c01_signal_after_pending_snapshot_can_return_with_nonraising_caller(self):
        # Limitation oracle, deliberately NOT an assertion of atomic cancellation.
        for signame in ('SIGTERM', 'SIGHUP'):
            with self.subTest(signal=signame):
                value = self.prompt_probe('after_pending_snapshot', signame)
                self.assertEqual(value['outcome'], 'RETURNED')
                self.assertTrue(value['synthetic_value_returned'])
                self.assertIn(int(getattr(signal, signame)), value['injections'][0]['mask'])

    def test_c01_signal_after_final_check_belongs_to_caller(self):
        for signame in ('SIGTERM', 'SIGHUP'):
            with self.subTest(signal=signame):
                value = self.prompt_probe('after_final_check', signame)
                self.assertEqual(value['outcome'], 'RETURNED')
                self.assertTrue(value['synthetic_value_returned'])
                self.assertNotIn(int(getattr(signal, signame)), value['injections'][0]['mask'])

    def test_f03_mapper_literal_vocabulary_preserved_from_reference(self):
        def labels(source):
            result = set()
            for node in ast.walk(ast.parse(source)):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'finish':
                    self.assertIsInstance(node.args[0], ast.Constant)
                    result.add(node.args[0].value)
            return result
        old = (ROOT.parent/'reference/vendor/bridge_v002/efs_bridge/wire.py').read_text()
        actual = labels(inspect.getsource(wire.classify))
        self.assertEqual(actual, labels(old))
        self.assertTrue(actual <= observations._KNOWN_CLASSES)

    def test_f03_three_repaired_labels_reachable_and_aggregated_with_null_echo(self):
        cell, replies = fixtures.fixture('invocation_RAW')
        # Authored response derivatives only; nothing is dispatched or observed.
        from launcher.engine import make_interface
        interface = make_interface(cell['scenario'])
        prepared = wire.prepare(interface, wire.initial_history(interface))
        requested = wire.request_value(prepared)
        base = json.loads(replies[-1]['body'])
        base['tools'] = deepcopy(requested['tools'])
        for tool in base['tools']:
            tool['output_schema'] = None
        for label in ('RETURNED_SETTINGS_MISMATCH', 'COMMENTARY_WITHOUT_FINAL', 'FINAL_SIZE_LIMIT'):
            with self.subTest(classification=label):
                response = deepcopy(base)
                if label == 'RETURNED_SETTINGS_MISMATCH':
                    response['store'] = True
                elif label == 'COMMENTARY_WITHOUT_FINAL':
                    response['output'][0]['phase'] = 'commentary'
                else:
                    response['output'][0]['content'][0]['text'] = 'x' * 65537
                mapped, _ = wire.classify(wire.retain_exchange(wire.http_fixture(canonical(response))), prepared=prepared)
                self.assertEqual(mapped['kind'], label)
                self.assertEqual(mapped['call_indices'], [])
                self.assertIsNone(mapped['final_index'])
                inspection = record()
                inspection['request_observations'][0]['classification'] = mapped['kind']
                summary = observations.observation_summary(inspection)
                self.assertEqual(summary['classification_counts'], {label: 1})
                self.assertEqual(summary['provider_observations']['recorded_complete_http_responses'], 0)
