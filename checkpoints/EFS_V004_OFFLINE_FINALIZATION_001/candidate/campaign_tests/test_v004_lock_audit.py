"""I03 lock audit: synthetic mutations only; no state or launcher transitions."""
import copy
import json
import unittest
from unittest.mock import patch

from launcher import ROOT, VERSION
from launcher import binding


class LockAuditTests(unittest.TestCase):
    def test_identity_and_tests_are_bound_without_operational_artifacts(self):
        source = binding.source_inventory()
        for name in ('launcher/__init__.py', 'run_launcher.py',
                     'protocol/LAUNCHER_TEST_PLAN.json',
                     'campaign_tests/test_v004_identity.py',
                     'campaign_tests/test_v004_lock_audit.py'):
            with self.subTest(bound_path=name):
                self.assertIn(name, source)
        self.assertNotIn('SOURCE_LOCK.json', source)
        self.assertFalse(any(part in ('scratch', 'work_evidence')
                             for name in source for part in name.split('/')))
        plan = json.loads((ROOT/'protocol/LAUNCHER_TEST_PLAN.json').read_bytes())
        self.assertEqual(plan['version'], VERSION)
        self.assertEqual(plan['provider_requests_permitted'], 0)
        self.assertIn(self.id(), plan['campaign_test_ids'])

    def test_synthetic_inventory_edits_are_rejected(self):
        source = binding.source_inventory()
        target = 'launcher/__init__.py'
        variants = {label: copy.deepcopy(source) for label in
                    ('missing_identity', 'changed_digest', 'changed_size', 'added_source')}
        del variants['missing_identity'][target]
        variants['changed_digest'][target]['sha256'] = '0'*64
        variants['changed_size'][target]['bytes'] += 1
        variants['added_source']['launcher/synthetic_unlocked.py'] = {
            'bytes': 0, 'sha256': '0'*64}
        for label, changed in variants.items():
            with self.subTest(mutation=label), \
                    patch.object(binding, 'source_inventory', return_value=changed):
                with self.assertRaisesRegex(ValueError, '^LAUNCHER_SOURCE_LOCK_MISMATCH$'):
                    binding.check_source()

    def test_synthetic_lock_rewrites_are_rejected(self):
        lock_path = ROOT/'SOURCE_LOCK.json'
        original = binding.read_json(lock_path)
        variants = {label: copy.deepcopy(original) for label in
                    ('wrong_schema', 'wrong_pin', 'coherent_wrong_files', 'extra_field')}
        variants['wrong_schema']['schema'] = 'synthetic-unaccepted-lock/1'
        variants['wrong_pin']['source_inventory_sha256'] = '0'*64
        rewritten = variants['coherent_wrong_files']
        del rewritten['files']['launcher/__init__.py']
        rewritten['source_inventory_sha256'] = binding.pin(rewritten['files'])
        variants['extra_field']['synthetic_unapproved_field'] = None
        real_read = binding.read_json
        for label, changed in variants.items():
            def read(path, changed=changed):
                return changed if path == lock_path else real_read(path)
            with self.subTest(mutation=label), patch.object(binding, 'read_json', side_effect=read):
                with self.assertRaisesRegex(ValueError, '^LAUNCHER_SOURCE_LOCK_MISMATCH$'):
                    binding.check_source()
