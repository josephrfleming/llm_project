"""Worker-9 I06 additions: SIGINT handoff and pre-protection setup failures.

Synthetic characterization only. The recovered nine I06 methods retain their
identities and are counted separately from these three new methods.
"""
from contextlib import ExitStack
import signal
import sys
import unittest
from unittest.mock import patch

from campaign_tests import test_i06_preservation as recovered
from efs_bridge import https_worker


class I06RecoveryTests(unittest.TestCase):
    def test_f01_setup_failures_never_reach_ready_config_or_exchange(self):
        setup = ('parent_death_guard', 'signal.signal', 'signal.setitimer')
        for failed in setup:
            with self.subTest(failure=failed), ExitStack() as stack:
                mocks = {}
                for name in setup + ('protect_credential_process', 'emit',
                                     'read_config', 'perform_exchange'):
                    target = https_worker
                    parts = name.split('.')
                    for part in parts[:-1]:
                        target = getattr(target, part)
                    mocks[name] = stack.enter_context(patch.object(
                        target, parts[-1], side_effect=OSError('I06_SYNTHETIC_SETUP')
                        if name == failed else None))
                stack.enter_context(patch.object(https_worker.time, 'monotonic_ns', return_value=1))
                stack.enter_context(patch.object(sys, 'argv',
                    ['synthetic-worker', '--deadline-ns', '10', '--parent-pid', '2']))
                # Setup is outside main's error-to-status conversion. Do not
                # claim a returned status or timer cleanup on these paths.
                with self.assertRaisesRegex(OSError, '^I06_SYNTHETIC_SETUP$'):
                    https_worker.main()
                mocks[failed].assert_called_once()
                for name in ('protect_credential_process', 'emit',
                             'read_config', 'perform_exchange'):
                    mocks[name].assert_not_called()
                for name in setup[setup.index(failed) + 1:]:
                    mocks[name].assert_not_called()

    def test_f02_sigint_pending_before_snapshot_raises_after_restoration(self):
        value = recovered.I06PreservationTests().prompt_probe('before_pending_snapshot', 'SIGINT')
        self.assertEqual(value['outcome'], 'KeyboardInterrupt')
        self.assertFalse(value['synthetic_value_returned'])
        self.assertIn(int(signal.SIGINT), value['injections'][0]['mask'])
        self.assertTrue(value['injections'][0]['echo_at_injection'])

    def test_c01_sigint_late_handoff_can_return_to_nonraising_caller(self):
        for schedule in ('after_pending_snapshot', 'after_final_check'):
            with self.subTest(schedule=schedule):
                value = recovered.I06PreservationTests().prompt_probe(schedule, 'SIGINT')
                self.assertEqual(value['outcome'], 'RETURNED')
                self.assertTrue(value['synthetic_value_returned'])
                self.assertTrue(value['injections'][0]['echo_at_injection'])
                self.assertEqual(int(signal.SIGINT) in value['injections'][0]['mask'],
                                 schedule == 'after_pending_snapshot')
