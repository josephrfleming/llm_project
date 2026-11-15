"""V003-relative checks replacing seven inapplicable archive/version methods.

The supplied source-only reference is the oracle. These methods do not claim
access to, or independent validation of, private historical archives.
"""
import ast
import hashlib
import json
from pathlib import Path
import unittest
from launcher import ROOT, VERSION, EXERCISE
from launcher import binding

REFERENCE = ROOT.parent/'reference'


def files(directory):
    return {p.relative_to(directory).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in directory.rglob('*') if p.is_file()}


class V004PreservationTests(unittest.TestCase):
    def test_v003_relative_runtime_and_separate_namespace(self):
        for name in ('launcher/authority.py', 'launcher/engine.py', 'launcher/protocol.py',
                     'launcher/state.py', 'launcher/storage.py', 'launcher/transport.py',
                     'vendor/bridge_v002/efs_bridge/accounting.py',
                     'vendor/bridge_v002/efs_bridge/https_transport.py'):
            with self.subTest(path=name):
                self.assertEqual((ROOT/name).read_bytes(), (REFERENCE/name).read_bytes())
        self.assertNotEqual(EXERCISE, 'EFS_INTEROPERABILITY_12CELL_001')

    def test_v003_relative_checkpoint_preservation(self):
        self.assertEqual(files(ROOT/'checkpoint'), files(REFERENCE/'checkpoint'))
        self.assertEqual(binding.check_dependencies()['v002_zip_sha256'], binding.V002_ZIP)

    def test_v003_relative_original_tests_preserved(self):
        for name in ('launcher_tests', 'vendor/bridge_v002/bridge_tests',
                     'vendor/bridge_v002/baseline_009'):
            with self.subTest(path=name):
                self.assertEqual(files(ROOT/name), files(REFERENCE/name))

    def receipt(self):
        # A complete synthetic receipt with current IDs/settings; not an actual
        # verification receipt, grant, or host attestation.
        from launcher.storage import digest
        from launcher.authority import host_identity
        plan = json.loads((ROOT/'protocol/LAUNCHER_TEST_PLAN.json').read_bytes())
        return {'schema':'efs-launcher-tests/1', 'version':VERSION, 'passed':True,
                'source_inventory_sha256':binding.pin(binding.source_inventory()),
                'test_plan_sha256':digest(plan), 'test_plan_reconciled':True,
                'source_unchanged':True, 'tests_run':len(plan['test_ids']),
                'outcomes':[{'id':i, 'outcome':'PASS'} for i in plan['test_ids']],
                'failures':0, 'errors':0, 'skipped':0, 'new_provider_requests':0,
                'reservations_released':False,
                'retained_v002_suite':{'passed':True, 'tests_run':144},
                'environment':{'host_binding':host_identity(), 'isolated':True,
                               'dont_write_bytecode':True}}

    def test_v004_rejects_complete_synthetic_v001_receipt(self):
        from launcher.authority import validate_receipt
        receipt = self.receipt()
        receipt['version'] = '1.0.0-candidate.1'
        receipt['source_inventory_sha256'] = '87154b60eebc4df8aa1d9a5075ec3b41be951b1ea97815fb3afa72fc00a4caf0'
        with self.assertRaisesRegex(ValueError, 'OFFLINE_RECEIPT_NOT_ACCEPTABLE'):
            validate_receipt(receipt)

    def test_v003_relative_vendor_delta_is_exact_patch(self):
        base = 'vendor/bridge_v002'
        old = files(REFERENCE/base)
        current = files(ROOT/base)
        # Runtime tests write only vendor scratch; it is not release source.
        old = {k:v for k,v in old.items() if not k.startswith('scratch/')}
        current = {k:v for k,v in current.items() if not k.startswith('scratch/')}
        self.assertEqual(set(current), set(old))
        self.assertEqual([k for k in old if old[k] != current[k]], ['efs_bridge/wire.py'])
        import difflib
        name = base+'/efs_bridge/wire.py'
        delta = ''.join(difflib.unified_diff((REFERENCE/name).read_text().splitlines(True),
                                            (ROOT/name).read_text().splitlines(True),
                                            fromfile='a/'+name, tofile='b/'+name))
        self.assertEqual(delta, (ROOT.parent/'mission/repair/TOOLS_ECHO_NULL_ONLY.patch').read_text())

    def test_v003_relative_parent_protection_unchanged(self):
        def protection(path):
            tree = ast.parse(path.read_text())
            return ast.dump(next(n for n in tree.body if isinstance(n, ast.FunctionDef)
                                 and n.name == 'protect_process'), include_attributes=False)
        self.assertEqual(protection(ROOT/'launcher/credentials.py'),
                         protection(REFERENCE/'launcher/credentials.py'))

    def test_v004_rejects_complete_synthetic_v003_receipt(self):
        from launcher.authority import validate_receipt
        receipt = self.receipt()
        receipt['version'] = '3.0.0-f02-r1-candidate.1'
        receipt['source_inventory_sha256'] = 'ac661efb7fb403c6546ea27370eba57e73cf7d73ab8b858d3a63aaa3547ae5c7'
        with self.assertRaisesRegex(ValueError, 'OFFLINE_RECEIPT_NOT_ACCEPTABLE'):
            validate_receipt(receipt)
