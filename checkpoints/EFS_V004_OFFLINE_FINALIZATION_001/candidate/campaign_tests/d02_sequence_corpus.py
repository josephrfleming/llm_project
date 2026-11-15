"""D02 authored event corpus; no model observations, engine.run or authority.

Encoding/hashing here deliberately uses stdlib, not the reader's digest helper.
The deterministic byte and ordering partitions are reproducible from this file.
"""
from copy import deepcopy
import hashlib
import json

TARGETS = ('launcher.storage', 'efs_bridge.storage')
ENGINES = ('launcher.engine', 'efs_bridge.engine')
RUN_ID = 'd0200000000000000000000000000000'


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False, allow_nan=False).encode('utf-8')


def sha(value):
    return hashlib.sha256(encode(value)).hexdigest()


def chain(steps, run_id=RUN_ID):
    previous = '0' * 64
    events = []
    for index, (kind, data) in enumerate(steps):
        body = {'schema': 'efs-bridge-event/1', 'run_id': run_id,
                'sequence': index, 'kind': kind, 'data': deepcopy(data),
                'previous_sha256': previous}
        previous = sha(body)
        events.append({**body, 'sha256': previous})
    return events


def frames(events):
    return [encode(event) + b'\n' for event in events]


def rebuild(events):
    return chain([(e['kind'], e['data']) for e in events])


def storage_events():
    return chain([('SYNTHETIC_STEP', {'synthetic': True, 'ordinal': i,
                                    'text': 'é/雪' if i == 2 else 'bounded'})
                  for i in range(4)])


def semantic_fixture(engine):
    """Pure replay ending in an expired admission, before any request exists.

    A synthetically complete *file export* is a control, never an acceptance
    receipt. Its terminal is HALTED, with no provider request or released hold.
    """
    from efs_bridge import accounting, fixtures
    cell, _ = fixtures.fixture('write_RAW')
    source = engine.source_inventory()
    policy = accounting.default_policy()
    launcher = engine.__name__ == 'launcher.engine'
    manifest = {
        'schema': 'efs-single-use-validation-run/1' if launcher else 'efs-provider-bridge-run/1',
        'version': engine.VERSION, 'run_id': RUN_ID,
        'provenance': engine.HTTPS_LABEL,
        'source_files': source, 'source_inventory_sha256': engine.pin(source),
        'baseline_pins': engine.baseline_pins(), 'policy': policy,
        'cells': [cell], 'run_start_ns': 100, 'new_provider_requests': 0,
        'reservations_released': False,
        'provider_context': {'mode': 'OFFLINE_HTTPS_IO_FIXTURE',
            'authorization_ref': None, 'actual_provider_execution': False,
            'attestation': 'LOCAL_RECORD_ASSERTION_NOT_INDEPENDENT'}}
    if launcher:
        manifest['authority'] = None
    manifest_pin = sha(manifest)
    steps = [
        ('START', {'manifest_sha256': manifest_pin}),
        ('CELL_START', {'cell_id': cell['id'], 'interface': engine.make_interface(cell['scenario'])}),
        ('ADMISSION_STOP', {'cell_id': cell['id'], 'request_id': RUN_ID + ':' + cell['id'] + ':0',
                            'at_ns': 100 + policy['whole_run_seconds'] * 1_000_000_000,
                            'code': 'DEADLINE_EXPIRED'}),
        ('CELL_END', {'cell_id': cell['id'], 'terminal': 'ADMISSION_DEADLINE_EXPIRED',
                      'state_sha256': sha({'case_id': 'current', 'disposition': 'OPEN', 'findings': []}),
                      'receipt_count': 0}),
        ('END', {'terminal': 'HALTED', 'completed_cells': 1,
                 'ledger_sha256': sha(accounting.halt(accounting.initial_state(policy, 100),
                                                    'ADMISSION_DEADLINE_EXPIRED')),
                 'reservation_status': 'HELD_SIMULATION_ONLY', 'new_provider_requests': 0})]
    return manifest, manifest_pin, chain(steps)
