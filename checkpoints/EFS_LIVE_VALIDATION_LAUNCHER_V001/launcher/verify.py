"""Offline source-bound verification of the adapter plus untouched V002 suite."""
import io
import json
import sys
import unittest
from datetime import datetime,timezone
from . import ROOT,VENDOR,VERSION
from .storage import new_run_directory,read_json,write_json,digest,canonical
from .binding import source_inventory,pin,check_source
from .authority import host_identity
from efs_runner.verify import RecordedResult

def verify(output):
    checked=check_source(); before=source_inventory()
    out=new_run_directory(output); start=datetime.now(timezone.utc).isoformat()
    plan=read_json(ROOT/'protocol/LAUNCHER_TEST_PLAN.json')
    # This interpreter rejects actual networking. Worker implementation tests use
    # authored pipes/mocks; this is not an OS-level child network namespace.
    def network_guard(event,args):
        if event in ('socket.connect','socket.getaddrinfo','socket.sendto'):
            raise RuntimeError('OFFLINE_VERIFICATION_NETWORK_FORBIDDEN')
    sys.addaudithook(network_guard)
    stream=io.StringIO()
    suite=unittest.defaultTestLoader.discover(str(ROOT/'launcher_tests'),top_level_dir=str(ROOT))
    result=unittest.TextTestRunner(stream=stream,verbosity=2,resultclass=RecordedResult).run(suite)
    # Preserve progress before the retained suite. Each suite executes the exact
    # pinned methods. This driver calls unittest directly; it does not claim
    # that V002's standalone CLI was invoked in a subprocess.
    write_json(out/'LAUNCHER_TEST_LOG.json',{'text':stream.getvalue()})
    write_json(out/'LAUNCHER_SUITE_PROGRESS.json',{'tests_run':result.testsRun,
        'outcomes':result.rows,'source_inventory_sha256':pin(before)})
    from efs_bridge import binding as old_binding
    old_source=old_binding.source_inventory(); old_baseline=old_binding.baseline_pins()
    old_plan=read_json(VENDOR/'protocol/BRIDGE_TEST_PLAN.json')
    old_stream=io.StringIO()
    old_suite=unittest.TestLoader().discover(str(VENDOR/'bridge_tests'),top_level_dir=str(VENDOR))
    old_result=unittest.TextTestRunner(stream=old_stream,verbosity=2,resultclass=RecordedResult).run(old_suite)
    old_ids=[r['id'] for r in old_result.rows]
    old_unchanged=(old_source==old_binding.source_inventory() and old_baseline==old_binding.baseline_pins())
    old_reconciled=(sorted(old_ids)==sorted(old_plan['test_ids']) and len(old_ids)==len(set(old_ids)))
    old_ok=bool(old_result.wasSuccessful() and old_result.testsRun==144==len(old_result.rows)
                and all(r['outcome']=='PASS' for r in old_result.rows) and old_unchanged and old_reconciled)
    old={'schema':'efs-launcher-retained-suite/1','invocation':'DIRECT_UNITTEST_SAME_INTERPRETER',
         'passed':old_ok,'tests_run':old_result.testsRun,'failures':len(old_result.failures),
         'errors':len(old_result.errors),'skipped':len(old_result.skipped),'outcomes':old_result.rows,
         'source_inventory_sha256':old_binding.pin(old_source),'baseline_pins':old_baseline,
         'source_unchanged':old_unchanged,'test_plan_reconciled':old_reconciled,
         'test_plan_sha256':digest(old_plan),'new_provider_requests':0,
         'scope':'Unchanged V002 methods under the new launcher test driver, not original CLI invocation.'}

    after=source_inventory(); ids=[r['id'] for r in result.rows]
    reconcile=(sorted(ids)==sorted(plan['test_ids']) and len(ids)==len(set(ids)))
    unchanged=before==after and check_source()==checked
    passed=bool(result.wasSuccessful() and len(result.rows)==result.testsRun
                and all(r['outcome']=='PASS' for r in result.rows) and reconcile and unchanged and old_ok)
    receipt={'schema':'efs-launcher-tests/1','version':VERSION,'passed':passed,'tests_run':result.testsRun,
             'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped),
             'outcomes':result.rows,'source_inventory_sha256':pin(before),'source_unchanged':unchanged,
             'test_plan_reconciled':reconcile,'test_plan_sha256':digest(plan),
             'retained_v002_suite':{'passed':old_ok,'tests_run':old.get('tests_run'),
                 'source_inventory_sha256':old.get('source_inventory_sha256'),'receipt_sha256':digest(old)},
             'environment':{'python':sys.version,'executable':sys.executable,'platform':sys.platform,
                 'isolated':bool(sys.flags.isolated),'dont_write_bytecode':bool(sys.dont_write_bytecode),
                 'host_binding':host_identity()},
             'started_utc':start,'finished_utc':datetime.now(timezone.utc).isoformat(),
             'new_provider_requests':0,'reservations_released':False,
             'test_provenance':'AUTHORED_FIXTURES_AND_TEMPORARY_GOVERNANCE_RECORDS_NOT_OWNER_LIVE_AUTHORITY',
             'independent_review_performed':False,
             'scope':'Offline tests in invoking environment, no independent host or provider attestation.',
             'dependencies':checked['dependencies']}
    write_json(out/'TEST_RESULTS.json',receipt);write_json(out/'TEST_LOG.json',{'text':stream.getvalue()})
    write_json(out/'V002_TEST_RESULTS.json',old)
    write_json(out/'V002_TEST_LOG.json',{'text':old_stream.getvalue()})
    write_json(out/'SOURCE_INVENTORY.json',before)
    write_json(out/'COMPLETE.json',{'test_results_sha256':digest(receipt),'source_inventory_sha256':pin(before)})
    print(stream.getvalue()); print(('PASS ' if passed else 'FAIL ')+str(out/'TEST_RESULTS.json'))
    return 0 if passed else 1
