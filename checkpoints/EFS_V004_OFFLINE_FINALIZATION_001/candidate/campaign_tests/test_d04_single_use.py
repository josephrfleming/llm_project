"""D04 independent synthetic single-use characterization; no production state.

Admission methods are exercised only with authored memory stores or fresh
candidate/scratch stores. Synthetic host/time adapters are not attestations.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from copy import deepcopy
from datetime import datetime, timezone
import os
from pathlib import Path
import tempfile
from threading import Barrier, Lock
import unittest
from unittest.mock import patch

from launcher import ROOT, VERSION, EXERCISE, authority, binding, engine, state
from launcher.storage import digest

OBSERVATIONS = []
FIXED_UTC = '2000-01-01T00:00:00+00:00'
HOST = {'uid': -1, 'machine_sha256': 'd' * 64,
        'boot_id': 'd0400000-0000-0000-0000-000000000000',
        'python_executable': 'SYNTHETIC_NOT_ATTESTED',
        'python_version': 'SYNTHETIC_NOT_ATTESTED', 'package_path': str(ROOT)}


class FixedDatetime(datetime):
    @classmethod
    def now(cls, tz=None):
        return datetime(2000, 1, 1, tzinfo=timezone.utc).astimezone(tz)


def bundle(source_pin, ordinal=1):
    """Authored fixtures, never obtained by a production prepare/authorize call."""
    rid = f'{ordinal:032x}'
    spec = authority.specification()
    c = {'schema': 'efs-single-use-contract/1', 'version': VERSION,
         'exercise_id': EXERCISE, 'run_id': rid, 'prepared_utc': FIXED_UTC,
         'source_inventory_sha256': source_pin, 'host_binding': deepcopy(HOST),
         'specification': spec, 'specification_sha256': digest(spec),
         'verification_receipt_sha256': 'd' * 64,
         'output_path': str(ROOT / 'scratch' / ('live-' + rid)),
         'authorization_state': 'PROPOSED_NOT_AUTHORIZED',
         'single_use_state_scope': 'OWNER_UID_HOST_LOCAL_NO_ROLLBACK_GUARANTEE'}
    account = authority.account_template()
    account.update(reviewed_utc=FIXED_UTC, retention_mode='DEFAULT_LOGGING_ACCEPTED',
                   github_checkpoint_status='OWNER_EXPLICITLY_DEFERS_PUSH_LOCAL_ARCHIVE_PRESERVED')
    account['checks'] = {k: True for k in account['checks']}
    r = {'schema': 'efs-experimental-readiness/1', 'contract_sha256': digest(c),
         'source_inventory_sha256': source_pin, 'account_review': account,
         'reviewed_utc': FIXED_UTC, 'status': 'READY_FOR_SEPARATE_OWNER_AUTHORIZATION',
         'live_authorized': False, 'verification_receipt_sha256': 'd' * 64}
    g = {'schema': 'efs-owner-live-grant/1', 'contract_sha256': digest(c),
         'readiness_sha256': digest(r), 'source_inventory_sha256': source_pin,
         'exercise_id': EXERCISE, 'grant_id': f'{ordinal + 100:032x}',
         'owner_statement': authority.expected_phrase(digest(c)),
         'authorized_utc': FIXED_UTC, 'authorized_at_ns': 100,
         'expires_at_ns': 100 + authority.AUTHORIZATION_WINDOW_NS,
         'boot_id': HOST['boot_id'], 'max_launches': 1, 'new_cap_usd': '11.00',
         'historical_hold_usd': '23.28', 'unresolved_historical_usage': ['004']}
    used = {'schema': 'efs-consumed-grant/1', 'contract_sha256': digest(c),
            'grant_sha256': digest(g), 'run_id': rid, 'run_start_ns': 101,
            'deadline_ns': 101 + 5400 * 10**9, 'consumed_utc': FIXED_UTC,
            'boot_id': HOST['boot_id'], 'status': 'CONSUMED_NO_RELAUNCH'}
    return {'contract': c, 'readiness': r, 'grant': g, 'consumption': used}


class MemoryStore:
    """Exclusive synthetic records; no filesystem or production namespace."""
    def __init__(self, records):
        self.records = deepcopy(records)
        self.lock = Lock()
        self.writes = []
        self.reads = []

    def create(self):
        return self

    def exists(self, name):
        return name in self.records

    def read(self, name):
        self.reads.append(name)
        if name not in self.records:
            raise FileNotFoundError(name)
        return deepcopy(self.records[name])

    def write(self, name, value):
        with self.lock:
            if name in self.records:
                raise FileExistsError(name)
            self.records[name] = deepcopy(value)
            self.writes.append(name)
        return value


def records(b, used=False):
    result = {name: b[key] for name, key in (
        ('CONTRACT.json', 'contract'), ('READINESS.json', 'readiness'), ('GRANT.json', 'grant'))}
    if used:
        result['CONSUMED.json'] = b['consumption']
    return result


class D04SingleUseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source_pin = binding.check_source()['source_inventory_sha256']

    def setUp(self):
        effects = ExitStack()
        self.addCleanup(effects.close)
        for obj, name in ((authority, 'production_store'), (engine, 'run')):
            effects.enter_context(patch.object(obj, name, side_effect=AssertionError('D04_FORBIDDEN_PRODUCTION_EFFECT')))
        effects.enter_context(patch('launcher.transport.exchange_with_worker',
                                   side_effect=AssertionError('D04_NO_TRANSPORT')))
        effects.enter_context(patch.object(authority, 'host_identity', return_value=deepcopy(HOST)))
        effects.enter_context(patch.object(authority, 'datetime', FixedDatetime))
        # Output existence is an authored input, not a probe of any live run.
        self.retained_output = False
        real_exists = Path.exists
        effects.enter_context(patch.object(authority.Path, 'exists', autospec=True,
            side_effect=lambda path: self.retained_output
            if path.parent == ROOT / 'scratch' and path.name.startswith('live-')
            else real_exists(path)))
        self.b = bundle(self.source_pin)

    def controller(self, b=None, used=False):
        return authority.Controller(MemoryStore(records(b or self.b, used)))

    def consume(self, ctrl, b=None, at=101, grant_pin=None):
        b = b or self.b
        return ctrl.consume(digest(b['contract']), grant_pin or digest(b['grant']), clock=lambda: at)

    def rejection(self, partition, case, expected, call):
        row = {'partition': partition, 'case': case, 'expected_error': expected}
        OBSERVATIONS.append(row)
        with self.assertRaises(ValueError) as caught:
            call()
        row['actual_error'] = str(caught.exception)
        self.assertEqual(row['actual_error'], expected)

    def test_single_use_survives_new_controller_instances(self):
        ctrl = self.controller()
        got = self.consume(ctrl)
        self.assertEqual(got, self.b)
        for attempt in range(3):
            other = authority.Controller(ctrl.store)
            self.rejection('retained_namespace', attempt, 'GRANT_CONSUMED_NO_RELAUNCH', lambda: self.consume(other))
        self.assertEqual(ctrl.store.writes, ['CONSUMED.json'])
        self.assertEqual(ctrl.store.records['CONSUMED.json'], self.b['consumption'])

    def test_consumed_namespace_blocks_prepare_readiness_authorize_and_consume(self):
        # Earlier receipt validation is stubbed ONLY to isolate prepare's marker
        # guard. This is explicitly not receipt, readiness or integration acceptance.
        for names in (('CONSUMED.json',), ('GRANT.json',), ('CONTRACT.json',)):
            store = MemoryStore({name: {} for name in names})
            with patch.object(authority, 'read_json', return_value={'synthetic': 'not_a_receipt'}), \
                    patch.object(authority, 'validate_receipt', return_value={'source_inventory_sha256': self.source_pin}), \
                    patch.object(authority, 'new_run_directory', side_effect=AssertionError('D04_NO_PREPARE_OUTPUT')):
                self.rejection('prepare_namespace_guard', names, 'EXERCISE_ALREADY_PREPARED_OR_CONSUMED',
                    lambda: authority.Controller(store).prepare('SYNTHETIC_NOT_READ', 'SYNTHETIC_NOT_CREATED'))
            self.assertEqual(store.writes, [])
        ctrl = self.controller(used=True)
        cp, rp = digest(self.b['contract']), digest(self.b['readiness'])
        self.rejection('consumed_transition_guard', 'readiness', 'READINESS_AFTER_AUTHORITY',
                       lambda: ctrl.readiness(cp, 'NOT_READ', 'NOT_CREATED'))
        self.rejection('consumed_transition_guard', 'authorize', 'GRANT_ALREADY_PRESENT_OR_CONSUMED',
                       lambda: ctrl.authorize(cp, rp, authority.expected_phrase(cp)))
        self.rejection('consumed_transition_guard', 'consume', 'GRANT_CONSUMED_NO_RELAUNCH', lambda: self.consume(ctrl))
        self.assertEqual(ctrl.store.writes, [])

    def test_corrupt_or_empty_marker_is_not_parsed_and_still_burns_admission(self):
        for marker in ({}, None, 'partial {', [], {'status': 'NOT_CONSUMED'}):
            ctrl = self.controller()
            ctrl.store.records['CONSUMED.json'] = marker
            before = deepcopy(ctrl.store.records)
            self.rejection('visible_marker', marker, 'GRANT_CONSUMED_NO_RELAUNCH', lambda: self.consume(ctrl))
            self.assertNotIn('CONSUMED.json', ctrl.store.reads)
            self.assertEqual(ctrl.store.records, before)

    def test_old_grants_cannot_cross_new_contract_or_readiness(self):
        newer = bundle(self.source_pin, 2)
        for field in ('contract', 'readiness'):
            changed = deepcopy(self.b)
            if field == 'contract':
                changed['contract'] = newer['contract']
                changed['readiness'] = newer['readiness']
            else:
                changed['readiness']['reviewed_utc'] = '2000-01-01T00:00:01+00:00'
            ctrl = self.controller(changed)
            self.rejection('old_grant_replay', field, 'GRANT_BINDING', lambda: self.consume(ctrl, changed))
            self.assertEqual(ctrl.store.writes, [])

    def test_stale_source_host_boot_and_legacy_exercise_do_not_admit(self):
        cases = []
        b = bundle('0' * 64); cases.append(('old_source', b, 'CONTRACT_SOURCE_CHANGED'))
        b = deepcopy(self.b); b['contract']['host_binding']['boot_id'] = '0' * 36
        cases.append(('old_boot', b, 'CONTRACT_HOST_OR_BOOT_CHANGED'))
        b = deepcopy(self.b); b['contract']['host_binding']['machine_sha256'] = '0' * 64
        cases.append(('other_host', b, 'CONTRACT_HOST_OR_BOOT_CHANGED'))
        for exercise in ('EFS_INTEROPERABILITY_12CELL_001', 'EFS_V003_SYNTHETIC_001'):
            b = deepcopy(self.b); b['contract']['exercise_id'] = exercise
            cases.append(('legacy:' + exercise, b, 'CONTRACT_IDENTITY'))
        for name, b, error in cases:
            with self.subTest(case=name):
                ctrl = self.controller(b)
                self.rejection('old_identity', name, error, lambda: self.consume(ctrl, b))
                self.assertEqual(ctrl.store.writes, [])

    def test_grant_time_boundaries_and_external_pin_are_exact(self):
        g = self.b['grant']
        for at, valid in ((99, False), (100, True), (g['expires_at_ns'] - 1, True),
                          (g['expires_at_ns'], False), (g['expires_at_ns'] + 1, False)):
            with self.subTest(at=at):
                ctrl = self.controller()
                if valid:
                    got = self.consume(ctrl, at=at)
                    self.assertEqual(got['consumption']['run_start_ns'], at)
                    OBSERVATIONS.append({'partition': 'time_boundary', 'case': at, 'accepted_synthetic': True})
                else:
                    self.rejection('time_boundary', at, 'GRANT_EXPIRED', lambda: self.consume(ctrl, at=at))
                    self.assertEqual(ctrl.store.writes, [])
        ctrl = self.controller()
        self.rejection('external_grant_pin', 'wrong_pin', 'EXTERNAL_GRANT_PIN_MISMATCH',
                       lambda: self.consume(ctrl, grant_pin='0' * 64))
        self.assertEqual(ctrl.store.writes, [])

    def test_single_launch_caps_and_extra_null_fields_remain_strict(self):
        for key, value, error in (('max_launches', 2, 'GRANT_LIMITS'), ('max_launches', True, 'GRANT_LIMITS'),
                ('new_cap_usd', '12.00', 'GRANT_LIMITS'), ('historical_hold_usd', '0', 'GRANT_LIMITS'),
                ('unresolved_historical_usage', [], 'GRANT_LIMITS'), ('extra_unapproved', None, 'GRANT_KEYS')):
            with self.subTest(key=key, value=value):
                b = deepcopy(self.b); b['grant'][key] = value
                ctrl = self.controller(b)
                self.rejection('strict_grant_fields', [key, value], error, lambda: self.consume(ctrl, b))
                self.assertEqual(ctrl.store.writes, [])

    def test_consumed_bundle_cannot_relabel_run_source_start_or_deadline(self):
        self.assertIs(authority.validate_execution_authority(self.b, self.source_pin,
                      self.b['contract']['run_id'], 101), self.b)
        for field, value, error in (('run_id', 'f' * 32, 'CONSUMPTION_BINDING'),
                ('grant_sha256', '0' * 64, 'CONSUMPTION_BINDING'),
                ('status', 'AVAILABLE', 'CONSUMPTION_BINDING'),
                ('deadline_ns', self.b['consumption']['deadline_ns'] + 1, 'CONSUMPTION_DEADLINE'),
                ('run_start_ns', 102, 'CONSUMPTION_DEADLINE')):
            b = deepcopy(self.b); b['consumption'][field] = value
            self.rejection('bundle_relabel', field, error,
                lambda: authority.validate_execution_authority(b, self.source_pin, self.b['contract']['run_id'], 101))
        self.rejection('bundle_relabel', 'external_new_run', 'CONSUMPTION_BINDING',
            lambda: authority.validate_execution_authority(self.b, self.source_pin, 'f' * 32, 101))
        self.rejection('bundle_relabel', 'external_new_source', 'CONSUMPTION_BINDING',
            lambda: authority.validate_execution_authority(self.b, '0' * 64, self.b['contract']['run_id'], 101))

    def test_historical_validation_is_not_fresh_admission(self):
        ctrl = self.controller(used=True)
        self.assertTrue(ctrl.verify_consumed(self.b))
        self.rejection('historical_not_admission', 'verify_then_reconsume', 'GRANT_CONSUMED_NO_RELAUNCH',
                       lambda: self.consume(ctrl))
        changed = deepcopy(self.b); changed['consumption']['consumed_utc'] = 'changed'
        self.rejection('historical_not_admission', 'changed_saved_bundle', 'AUTHORITY_STATE_CHANGED',
                       lambda: ctrl.verify_consumed(changed))

    def test_existing_output_blocks_without_creating_consumption(self):
        ctrl = self.controller()
        self.retained_output = True
        self.rejection('existing_output', 'retained_output', 'OUTPUT_ALREADY_EXISTS_NO_RELAUNCH', lambda: self.consume(ctrl))
        self.assertEqual(ctrl.store.writes, [])

    def disk_store(self):
        # mkdtemp creates a private directory; no chmod or existing state reset.
        temp = tempfile.TemporaryDirectory(prefix='d04-synthetic-', dir=ROOT / 'scratch')
        self.addCleanup(temp.cleanup)
        store = state.StateStore(Path(temp.name) / 'state').create()
        for name, value in records(self.b).items():
            store.write(name, value)
        return store

    def test_real_exclusive_store_serializes_two_prechecked_consumers(self):
        store = self.disk_store()
        barrier = Barrier(2)
        original = store.write
        def synchronized(name, value):
            if name == 'CONSUMED.json':
                barrier.wait(timeout=10)
            return original(name, value)
        def attempt(_):
            try:
                self.consume(authority.Controller(store))
                return 'ADMITTED_SYNTHETIC'
            except FileExistsError:
                return 'EXCLUSIVE_LOSER'
        with patch.object(store, 'write', side_effect=synchronized), ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(attempt, range(2)))
        self.assertCountEqual(outcomes, ['ADMITTED_SYNTHETIC', 'EXCLUSIVE_LOSER'])
        self.assertEqual(store.read('CONSUMED.json'), self.b['consumption'])
        OBSERVATIONS.append({'partition': 'real_exclusive_race', 'outcomes': outcomes,
                             'both_passed_precheck': True})

    def test_real_partial_write_and_fsync_failures_retain_nonreusable_markers(self):
        for mode in ('partial_write', 'record_fsync', 'directory_fsync'):
            with self.subTest(mode=mode):
                store = self.disk_store(); ctrl = authority.Controller(store)
                original_sync = os.fsync
                calls = []
                def partial(fd, raw):
                    os.write(fd, b'{')
                    raise OSError('D04_INJECTED_PARTIAL_WRITE')
                def sync(fd):
                    calls.append(fd)
                    if len(calls) == (1 if mode == 'record_fsync' else 2):
                        raise OSError('D04_INJECTED_FSYNC')
                    return original_sync(fd)
                target, effect = ('_full_write', partial) if mode == 'partial_write' else ('os.fsync', sync)
                with patch('launcher.state.' + target, side_effect=effect):
                    with self.assertRaises(OSError):
                        self.consume(ctrl)
                raw = (store.path / 'CONSUMED.json').read_bytes()
                self.assertTrue(store.exists('CONSUMED.json'))
                if mode == 'partial_write':
                    self.assertEqual(raw, b'{')
                else:
                    self.assertEqual(store.read('CONSUMED.json'), self.b['consumption'])
                self.rejection('real_failed_commit', mode, 'GRANT_CONSUMED_NO_RELAUNCH',
                               lambda: self.consume(authority.Controller(state.StateStore(store.path))))
                self.assertEqual((store.path / 'CONSUMED.json').read_bytes(), raw)
                OBSERVATIONS.append({'partition': 'retained_failed_commit', 'mode': mode,
                                     'marker_bytes': len(raw), 'stable_storage_proven': False})
