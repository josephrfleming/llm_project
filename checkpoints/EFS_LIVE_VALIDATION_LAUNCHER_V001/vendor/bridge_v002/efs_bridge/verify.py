"""Source-bound offline verification receipts with exact test-plan reconciliation."""
import io
import sys
import unittest
from datetime import datetime, timezone
from . import ROOT, VERSION, LABEL
from .binding import baseline_pins, source_inventory, pin
from .storage import new_run_directory, write_json, read_json, digest
from efs_runner.verify import RecordedResult


def verify(output):
    started = datetime.now(timezone.utc).isoformat()
    source, baseline = source_inventory(), baseline_pins()
    out = new_run_directory(output)
    plan = read_json(ROOT / 'protocol' / 'BRIDGE_TEST_PLAN.json')
    stream = io.StringIO()
    suite = unittest.defaultTestLoader.discover(str(ROOT/'bridge_tests'), top_level_dir=str(ROOT))
    result = unittest.TextTestRunner(stream=stream, verbosity=2, resultclass=RecordedResult).run(suite)
    ids = [row['id'] for row in result.rows]
    unchanged = source == source_inventory() and baseline == baseline_pins()
    reconciled = sorted(ids) == sorted(plan['test_ids']) and len(ids) == len(set(ids))
    passed = bool(result.wasSuccessful() and unchanged and reconciled and
                  len(result.rows) == result.testsRun and all(row['outcome'] == 'PASS' for row in result.rows))
    receipt = {'schema':'efs-bridge-test-results/1', 'version':VERSION, 'provenance':LABEL,
        'passed':passed, 'tests_run':result.testsRun, 'failures':len(result.failures),
        'errors':len(result.errors), 'skipped':len(result.skipped),
        'outcomes':result.rows, 'source_inventory_sha256':pin(source), 'baseline_pins':baseline,
        'source_unchanged':unchanged, 'test_plan_reconciled':reconciled, 'test_plan_sha256':digest(plan),
        'started_utc':started, 'finished_utc':datetime.now(timezone.utc).isoformat(),
        'environment':{'python':sys.version, 'executable':sys.executable, 'platform':sys.platform,
                       'isolated':bool(sys.flags.isolated), 'dont_write_bytecode':bool(sys.dont_write_bytecode)},
        'command':[sys.executable,'-I','-B',str(ROOT/'run_bridge.py'),'verify','--output',str(out)],
        'new_provider_requests':0, 'reservations_released':False,
        'scope':'Offline verification in the invoking environment; no independent host or real-provider attestation.',
        'simulated_live_format_tests':'Synthetic structural report inputs only; no actual provider observations.'}
    write_json(out/'SOURCE_INVENTORY.json', source)
    write_json(out/'TEST_RESULTS.json', receipt)
    write_json(out/'TEST_LOG.json', {'text':stream.getvalue()})
    write_json(out/'COMPLETE.json', {'test_results_sha256':digest(receipt),
                                     'source_inventory_sha256':pin(source)})
    print(stream.getvalue())
    print('PASS' if passed else 'FAIL', out/'TEST_RESULTS.json')
    return 0 if passed else 1
