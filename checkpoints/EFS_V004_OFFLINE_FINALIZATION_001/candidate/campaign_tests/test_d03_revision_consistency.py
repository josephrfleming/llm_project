"""D03: synthetic revision binding, separate from integration acceptance.

Only in-memory records/inventories are changed. Original tests, archives,
reference files, baseline files and production state are never written.
"""
from contextlib import ExitStack, contextmanager
from copy import deepcopy
import hashlib
import json
import unittest
from unittest.mock import patch

from launcher import ROOT, VERSION, EXERCISE, OFFLINE, authority, binding, engine
from efs_bridge import accounting, fixtures
from efs_bridge import binding as bridge_binding

OBSERVATIONS = []
SYNTHETIC_HOST = {'uid': -1, 'machine_sha256': 'd' * 64,
                  'boot_id': 'd0300000-0000-0000-0000-000000000000',
                  'python_executable': 'SYNTHETIC_NOT_ATTESTED',
                  'python_version': 'SYNTHETIC_NOT_ATTESTED', 'package_path': str(ROOT)}


def sha(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                    ensure_ascii=True, allow_nan=False).encode('ascii')).hexdigest()


def lock(source):
    return {'schema': 'efs-launcher-source-lock/1',
            'source_inventory_sha256': sha(source), 'files': deepcopy(source)}


def revision(source, operation):
    result = deepcopy(source)
    name = 'launcher/protocol.py'
    if operation == 'same_size_edit':
        result[name]['sha256'] = '0' * 64
    elif operation == 'size_edit':
        result[name]['bytes'] += 1
    elif operation == 'delete':
        del result[name]
    elif operation == 'add':
        result['launcher/d03_synthetic_not_on_disk.py'] = {'bytes': 0, 'sha256': hashlib.sha256(b'').hexdigest()}
    else:
        raise ValueError(operation)
    return result


@contextmanager
def candidate_revision(source, source_lock):
    original = binding.read_json
    def read(path):
        return deepcopy(source_lock) if path == ROOT / 'SOURCE_LOCK.json' else original(path)
    with patch.object(binding, 'source_inventory', return_value=source), \
            patch.object(binding, 'read_json', side_effect=read):
        yield


def manifest(source):
    cell, _ = fixtures.fixture('write_RAW')
    return {'schema': 'efs-single-use-validation-run/1', 'version': VERSION,
            'run_id': 'd03' + '0' * 29, 'provenance': OFFLINE,
            'source_files': deepcopy(source), 'source_inventory_sha256': sha(source),
            'baseline_pins': bridge_binding.baseline_pins(),
            'policy': accounting.default_policy(), 'cells': [cell], 'run_start_ns': 100,
            'new_provider_requests': 0, 'reservations_released': False, 'authority': None,
            'provider_context': {'mode': 'OFFLINE_HTTPS_IO_FIXTURE', 'authorization_ref': None,
                                 'actual_provider_execution': False,
                                 'attestation': 'LOCAL_RECORD_ASSERTION_NOT_INDEPENDENT'}}


def contract(source):
    spec = authority.specification()
    run_id = 'd03' + '0' * 29
    return {'schema': 'efs-single-use-contract/1', 'version': VERSION,
            'exercise_id': EXERCISE, 'run_id': run_id,
            'prepared_utc': '2000-01-01T00:00:00+00:00',
            'source_inventory_sha256': sha(source), 'host_binding': deepcopy(SYNTHETIC_HOST),
            'specification': spec, 'specification_sha256': sha(spec),
            'verification_receipt_sha256': 'd' * 64,
            'output_path': str(ROOT / 'scratch' / ('live-' + run_id)),
            'authorization_state': 'PROPOSED_NOT_AUTHORIZED',
            'single_use_state_scope': 'OWNER_UID_HOST_LOCAL_NO_ROLLBACK_GUARANTEE'}


class MemoryContractStore:
    """Read-only authored record, no filesystem store or authorization API."""
    def __init__(self, value):
        self.value = deepcopy(value)
        self.reads = []

    def read(self, name):
        if name != 'CONTRACT.json':
            raise AssertionError('D03_UNEXPECTED_STORE_READ')
        self.reads.append(name)
        return deepcopy(self.value)


class D03RevisionConsistencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = binding.source_inventory()

    def setUp(self):
        effects = ExitStack()
        self.addCleanup(effects.close)
        # Pure validators and Controller.current only; no launcher transitions.
        for target, names in ((authority, ('production_store',)),
                              (authority.Controller, ('prepare', 'readiness', 'authorize', 'consume', 'status')),
                              (engine, ('run', 'MockRuntime', 'validate_execution_authority'))):
            for name in names:
                if hasattr(target, name):
                    effects.enter_context(patch.object(target, name,
                        side_effect=AssertionError('D03_FORBIDDEN_EFFECT')))
        effects.enter_context(patch.object(authority, 'host_identity', return_value=deepcopy(SYNTHETIC_HOST)))
        effects.enter_context(patch('launcher.transport.exchange_with_worker',
                                  side_effect=AssertionError('D03_NO_TRANSPORT')))

    def observe(self, partition, case, expected, call):
        row = {'partition': partition, 'case': case, 'expected_error': expected}
        OBSERVATIONS.append(row)
        try:
            result = call()
        except ValueError as exc:
            row['actual_error'] = str(exc)
            self.assertEqual(str(exc), expected, row)
            return None
        else:
            row['actual_error'] = None
            self.assertIsNone(expected, row)
            return result

    def test_source_lock_rejects_stale_lock_and_accepts_coherent_candidate_revisions(self):
        self.assertEqual(sha(self.source), binding.pin(self.source))
        for operation in ('same_size_edit', 'size_edit', 'add', 'delete'):
            changed = revision(self.source, operation)
            self.assertNotEqual(sha(changed), sha(self.source))
            for coherent in (False, True):
                with self.subTest(operation=operation, coherent=coherent), \
                        candidate_revision(changed, lock(changed if coherent else self.source)):
                    result = self.observe('candidate_revision', [operation, coherent],
                        None if coherent else 'LAUNCHER_SOURCE_LOCK_MISMATCH', binding.check_source)
                    if coherent:
                        self.assertEqual(result['source_inventory_sha256'], sha(changed))

    def test_dependency_and_immutable_baseline_damage_are_distinct_from_candidate_edits(self):
        old_source = bridge_binding.source_inventory()
        altered = deepcopy(old_source)
        altered['efs_bridge/wire.py']['sha256'] = '0' * 64
        with patch.object(bridge_binding, 'source_inventory', return_value=altered):
            self.observe('active_dependency_damage', 'wire_digest',
                         'ACTIVE_BRIDGE_SOURCE_MISMATCH', binding.check_source)
        real_inventory = bridge_binding.inventory
        for directory, error in (('candidate', 'ACCEPTED_009_SOURCE_CHANGED'),
                                 ('frozen', 'FROZEN_V2_SOURCE_CHANGED')):
            def inventory(path, directory=directory):
                result = real_inventory(path)
                if path == bridge_binding.BASE / directory:
                    result[next(iter(result))]['sha256'] = '0' * 64
                return result
            with self.subTest(directory=directory), patch.object(bridge_binding, 'inventory', side_effect=inventory):
                self.observe('immutable_baseline_damage', directory, error, binding.check_source)

    def test_original_tests_checkpoint_and_entire_baseline_equal_readonly_reference(self):
        for name in ('launcher_tests', 'vendor/bridge_v002/bridge_tests',
                     'vendor/bridge_v002/baseline_009', 'checkpoint'):
            with self.subTest(path=name):
                actual = bridge_binding.inventory(ROOT / name)
                reference = bridge_binding.inventory(ROOT.parent / 'reference' / name)
                self.assertEqual(actual, reference)
                OBSERVATIONS.append({'partition': 'actual_preservation', 'path': name,
                    'files': len(actual), 'inventory_sha256': sha(actual), 'equal_reference': True})

    def test_manifest_revision_matrix_rejects_old_and_future_source_records(self):
        sources = (self.source, revision(self.source, 'same_size_edit'), revision(self.source, 'add'))
        for recorded, source in enumerate(sources):
            record = manifest(source)
            for current, current_source in enumerate(sources):
                with self.subTest(recorded=recorded, current=current), \
                        patch.object(engine, 'source_inventory', return_value=current_source):
                    self.observe('manifest_revision_matrix', [recorded, current],
                        None if recorded == current else 'CURRENT_BRIDGE_SOURCE_MISMATCH',
                        lambda: engine.Reduction(record, sha(record)))

    def test_manifest_external_pin_internal_pin_baseline_and_version_are_separate(self):
        original = manifest(self.source)
        cases = []
        m = deepcopy(original); m['run_start_ns'] += 1
        cases.append(('external_pin', m, sha(original), 'EXTERNAL_MANIFEST_PIN'))
        m = deepcopy(original); m['source_files'] = revision(self.source, 'size_edit')
        cases.append(('internal_source_pin', m, sha(m), 'SOURCE_INVENTORY_PIN'))
        m = deepcopy(original); m['baseline_pins']['frozen'] = '0' * 64
        cases.append(('baseline_pin', m, sha(m), 'BASELINE_PINS'))
        for version in ('1.0.0-candidate.1', '3.0.0-f02-r1-candidate.1', VERSION + '-other'):
            m = deepcopy(original); m['version'] = version
            cases.append(('version:' + version, m, sha(m), 'MANIFEST_IDENTITY'))
        m = deepcopy(original); m['extra_unapproved'] = None
        cases.append(('extra_null', m, sha(m), 'MANIFEST_KEYS'))
        for name, record, external_pin, error in cases:
            with self.subTest(case=name):
                self.observe('manifest_independent_bindings', name, error,
                             lambda: engine.Reduction(record, external_pin))

    def test_manifest_reduction_does_not_replace_source_lock_validation(self):
        changed = revision(self.source, 'same_size_edit')
        record = manifest(changed)
        with candidate_revision(changed, lock(self.source)), \
                patch.object(engine, 'source_inventory', return_value=changed):
            self.observe('validator_layer_limits', 'matching_manifest_without_current_lock', None,
                         lambda: engine.Reduction(record, sha(record)))
            self.observe('validator_layer_limits', 'separate_lock_check',
                         'LAUNCHER_SOURCE_LOCK_MISMATCH', binding.check_source)

    def test_contract_structural_validation_is_separate_from_current_source_binding(self):
        sources = (self.source, revision(self.source, 'same_size_edit'), revision(self.source, 'add'))
        for recorded, source in enumerate(sources):
            record = contract(source)
            self.observe('contract_structural_limit', recorded, None,
                         lambda: authority.validate_contract(record))
            for current, current_source in enumerate(sources):
                store = MemoryContractStore(record)
                with self.subTest(recorded=recorded, current=current), \
                        candidate_revision(current_source, lock(current_source)):
                    self.observe('contract_revision_matrix', [recorded, current],
                        None if recorded == current else 'CONTRACT_SOURCE_CHANGED',
                        lambda: authority.Controller(store).current(sha(record)))
                self.assertEqual(store.reads, ['CONTRACT.json'])

    def test_contract_external_pin_specification_identity_and_host_remain_exact(self):
        original = contract(self.source)
        for field, value, error in (
                ('version', '3.0.0-f02-r1-candidate.1', 'CONTRACT_IDENTITY'),
                ('exercise_id', 'EFS_INTEROPERABILITY_12CELL_001', 'CONTRACT_IDENTITY'),
                ('specification_sha256', '0' * 64, 'CONTRACT_SPECIFICATION_CHANGED'),
                ('extra_unapproved', None, 'CONTRACT_KEYS')):
            record = deepcopy(original); record[field] = value
            with self.subTest(field=field):
                self.observe('contract_independent_bindings', field, error,
                             lambda: authority.validate_contract(record))
        record = deepcopy(original); record['specification']['automatic_retries'] = 1
        record['specification_sha256'] = sha(record['specification'])
        self.observe('contract_independent_bindings', 'self_rehashed_wrong_specification',
            'CONTRACT_SPECIFICATION_CHANGED', lambda: authority.validate_contract(record))
        self.observe('contract_independent_bindings', 'stale_external_pin', 'EXTERNAL_CONTRACT_PIN_MISMATCH',
            lambda: authority.Controller(MemoryContractStore(original)).current('0' * 64))
        record = deepcopy(original); record['host_binding']['boot_id'] = '0' * 36
        self.observe('contract_independent_bindings', 'wrong_synthetic_host', 'CONTRACT_HOST_OR_BOOT_CHANGED',
            lambda: authority.Controller(MemoryContractStore(record)).current(sha(record)))

    def test_receipt_source_and_test_plan_must_both_match_current_revision(self):
        plan = binding.read_json(ROOT / 'protocol/LAUNCHER_TEST_PLAN.json')
        receipt = {'schema': 'efs-launcher-tests/1', 'version': VERSION, 'passed': True,
            'source_inventory_sha256': sha(self.source), 'test_plan_sha256': sha(plan),
            'test_plan_reconciled': True, 'source_unchanged': True,
            'tests_run': len(plan['test_ids']),
            'outcomes': [{'id': i, 'outcome': 'PASS'} for i in plan['test_ids']],
            'failures': 0, 'errors': 0, 'skipped': 0, 'new_provider_requests': 0,
            'reservations_released': False, 'retained_v002_suite': {'passed': True, 'tests_run': 144},
            'environment': {'host_binding': deepcopy(SYNTHETIC_HOST),
                            'isolated': True, 'dont_write_bytecode': True}}
        self.observe('synthetic_receipt_binding', 'current_control', None,
                     lambda: authority.validate_receipt(receipt))
        changed = revision(self.source, 'same_size_edit')
        with candidate_revision(changed, lock(changed)):
            self.observe('synthetic_receipt_binding', 'stale_source', 'OFFLINE_RECEIPT_NOT_ACCEPTABLE',
                         lambda: authority.validate_receipt(receipt))
            updated = deepcopy(receipt); updated['source_inventory_sha256'] = sha(changed)
            self.observe('synthetic_receipt_binding', 'matching_source_control', None,
                         lambda: authority.validate_receipt(updated))
        for field, value in (('test_plan_sha256', '0' * 64), ('version', '3.0.0-f02-r1-candidate.1')):
            changed_receipt = deepcopy(receipt); changed_receipt[field] = value
            with self.subTest(field=field):
                self.observe('synthetic_receipt_binding', field, 'OFFLINE_RECEIPT_NOT_ACCEPTABLE',
                             lambda: authority.validate_receipt(changed_receipt))
        # A same-count substituted method must not pass identity reconciliation.
        changed_receipt = deepcopy(receipt)
        changed_receipt['outcomes'][0]['id'] = 'synthetic.unplanned_method'
        self.observe('synthetic_receipt_binding', 'same_count_wrong_method', 'OFFLINE_RECEIPT_NOT_ACCEPTABLE',
                     lambda: authority.validate_receipt(changed_receipt))
