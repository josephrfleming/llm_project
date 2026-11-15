"""V004 identity and source binding regressions; no production transitions."""
import json
import unittest
from unittest.mock import patch
from launcher import ROOT, VERSION, EXERCISE
from launcher.binding import check_source, source_inventory, pin


class IdentityTests(unittest.TestCase):
    def test_separate_v004_disabled_identity(self):
        self.assertEqual(VERSION, '4.0.0-offline-candidate.1')
        self.assertEqual(EXERCISE, 'EFS_V004_PROSPECTIVE_DISABLED_001')

    def test_v004_source_lock_and_campaign_tests_are_bound(self):
        checked = check_source()
        self.assertEqual(checked['source_inventory_sha256'], pin(source_inventory()))
        self.assertNotEqual(checked['source_inventory_sha256'],
                            'ac661efb7fb403c6546ea27370eba57e73cf7d73ab8b858d3a63aaa3547ae5c7')
        self.assertIn('campaign_tests/test_tools_echo_null.py', source_inventory())

    def test_production_cli_commands_disabled_before_state_access(self):
        import run_launcher
        for command in ('prepare', 'readiness', 'authorize', 'launch', 'status'):
            with self.subTest(command=command), patch('sys.argv', ['run_launcher.py', command]), \
                    patch('launcher.authority.production_store', side_effect=AssertionError('NO_PRODUCTION_STATE')):
                with self.assertRaisesRegex(ValueError, 'V004_OFFLINE_DEVELOPMENT_ONLY'):
                    run_launcher.main()

    def test_verify_uses_applicable_offline_driver(self):
        from launcher.verify import verify
        with patch('campaign_tests.run_offline_validation.run', return_value=0) as run:
            self.assertEqual(verify(ROOT/'scratch/not-created-by-delegation-test'), 0)
        run.assert_called_once_with(ROOT/'scratch/not-created-by-delegation-test')
