"""Pin the V002 ancestor, exact tools-echo repair fork, and offline launcher V004."""
import hashlib
from pathlib import Path
from . import ROOT, VENDOR
from .storage import read_bytes, read_json, digest
from efs_bridge.binding import inventory, pin, baseline_pins

V002_ZIP = '8e5280145cd01f67cded6f9f659ec45dd2071b802790c5a0dce61d48b179505a'
V002_SOURCE = 'd820b19a2cb729c0f1107b9599abf22f3faa08edf784887a5d0093eda7d1659c'
ACTIVE_BRIDGE_SOURCE = 'ba924c74075ff3bb64963faeb162e710d5a0a4dc5b5c7427f5bd61755079063e'

V002_PLAN = '86dbdff0f1d44349e9c95b4346b5bdeb32b67a14ac5c8bc779ffe07dee417fef'

def source_inventory():
    result = {}
    for name in ('launcher','launcher_tests','campaign_tests','repair_tools','protocol','docs','checkpoint',
                 'vendor/bridge_v002/efs_bridge','vendor/bridge_v002/bridge_tests',
                 'vendor/bridge_v002/protocol','vendor/bridge_v002/docs','vendor/bridge_v002/baseline_009'):
        for path, entry in inventory(ROOT/name).items():
            result[name+'/'+path] = entry
    for name in ('run_launcher.py','README.txt','.gitignore','CHECK_OFFLINE.sh',
                 'vendor/bridge_v002/run_bridge.py','vendor/bridge_v002/README.txt'):
        raw = read_bytes(ROOT/name)
        result[name] = {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
    return result

def check_dependencies():
    from efs_bridge.binding import source_inventory as old_source
    if pin(old_source()) != ACTIVE_BRIDGE_SOURCE:
        raise ValueError('ACTIVE_BRIDGE_SOURCE_MISMATCH')
    pins = baseline_pins()
    raw = read_bytes(ROOT/'checkpoint/EFS_PROVIDER_BRIDGE_V002.zip')
    if hashlib.sha256(raw).hexdigest() != V002_ZIP:
        raise ValueError('V002_ARCHIVE_MISMATCH')
    receipt = read_json(ROOT/'checkpoint/V002_OWNER_TEST_RESULTS.json')
    ids = [r['id'] for r in receipt['outcomes']]
    if not (receipt['passed'] is True and receipt['tests_run']==144 and len(ids)==len(set(ids))==144
            and all(r['outcome']=='PASS' for r in receipt['outcomes'])
            and receipt['source_inventory_sha256']==V002_SOURCE
            and receipt['test_plan_sha256']==V002_PLAN and receipt['baseline_pins']==pins
            and receipt['new_provider_requests']==0 and receipt['source_unchanged'] is True):
        raise ValueError('V002_OWNER_RECEIPT_MISMATCH')
    return {'v002_zip_sha256':V002_ZIP,'v002_source_inventory_sha256':V002_SOURCE,
            'v002_owner_receipt_byte_sha256':hashlib.sha256(read_bytes(ROOT/'checkpoint/V002_OWNER_TEST_RESULTS.json')).hexdigest(),
            'baseline_pins':pins,
            'active_bridge_source_inventory_sha256':ACTIVE_BRIDGE_SOURCE,
            'active_dependency_is_pristine_v002':False}

def check_source():
    deps = check_dependencies()
    source = source_inventory()
    lock = read_json(ROOT/'SOURCE_LOCK.json')
    if lock != {'schema':'efs-launcher-source-lock/1','source_inventory_sha256':pin(source),'files':source}:
        raise ValueError('LAUNCHER_SOURCE_LOCK_MISMATCH')
    return {'source_inventory_sha256':pin(source),'dependencies':deps}
