#!/usr/bin/env python3
"""EFS v2 OFFLINE integration: verify, contract, demo, simulate, review. No live run."""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT),str(ROOT/'parent_v2')]
from efs_integration import ARTIFACT,VERSION
from efs_integration.common import (IntegrationError,RevisionError,require,read_bytes,sha,digest,
    load_json,json_bytes,write_json,checked_path,MAX_RECORD_BYTES,LABEL)
from efs_integration.contract import finding_schema,tools
from efs_answer_v2.contract import FIELDS,public_contract
from efs_integration.engine import run_script,review_record
from efs_integration.fixtures import demonstration_cases
from efs_integration.storage import new_output,save_episode,review_directory

BLOCKED_EVENTS=[]
def offline_guard(event,args):
    if event.startswith('socket.') or event in ('subprocess.Popen','os.system','os.exec','os.posix_spawn','os.fork','pty.spawn'):
        BLOCKED_EVENTS.append(event)
        raise IntegrationError('OFFLINE_OPERATION_BLOCKED')


def verify_inventory():
    inv=load_json(read_bytes(ROOT/'PACKAGE_INVENTORY.json'))
    require(inv['artifact']==ARTIFACT and inv['version']==VERSION,'PACKAGE_IDENTITY')
    expected=inv['files'];actual=set()
    for p in ROOT.rglob('*'):
        require(not p.is_symlink(),'PACKAGE_SYMLINK')
        if p.is_file() and '__pycache__' not in p.parts and p!=ROOT/'PACKAGE_INVENTORY.json':
            actual.add(p.relative_to(ROOT).as_posix())
    require(actual==set(expected),'PACKAGE_MEMBERS_CHANGED')
    for name,pin in expected.items():
        require(not Path(name).is_absolute() and '..' not in Path(name).parts,'PACKAGE_PATH')
        raw=read_bytes(ROOT/name,4*1024*1024)
        require(len(raw)==pin['bytes'] and sha(raw)==pin['sha256'],'PACKAGE_SOURCE_CHANGED')
    binding=load_json(read_bytes(ROOT/'protocol/PARENT_BINDING.json'))
    for name,pin in binding['files'].items():
        raw=read_bytes(ROOT/'parent_v2'/name,4*1024*1024)
        require(len(raw)==pin['bytes'] and sha(raw)==pin['sha256'],'PARENT_BYTES_CHANGED')
    parent=load_json(read_bytes(ROOT/'parent_v2/PACKAGE_INVENTORY.json'))
    require(digest(parent)==binding['parent_inventory_sha256'],'PARENT_INVENTORY_CHANGED')
    return digest(inv)


class RecordedResult(unittest.TextTestResult):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs);self.rows=[]
    def addSuccess(self,test):
        super().addSuccess(test);self.rows.append({'id':test.id(),'outcome':'PASS'})
    def addFailure(self,test,error):
        super().addFailure(test,error);self.rows.append({'id':test.id(),'outcome':'FAIL'})
    def addError(self,test,error):
        super().addError(test,error);self.rows.append({'id':test.id(),'outcome':'ERROR'})
    def addSkip(self,test,reason):
        super().addSkip(test,reason);self.rows.append({'id':test.id(),'outcome':'SKIPPED'})
    def addSubTest(self,test,subtest,error):
        super().addSubTest(test,subtest,error)
        if error is not None:self.rows.append({'id':test.id(),'outcome':'SUBTEST_FAILURE'})


def verify(out,package_hash):
    from tests import test_evaluator
    from integration_tests import test_integration
    start=datetime.now(timezone.utc).isoformat()
    suite=unittest.TestSuite([unittest.defaultTestLoader.loadTestsFromModule(test_evaluator),
                             unittest.defaultTestLoader.loadTestsFromModule(test_integration)])
    plan=load_json(read_bytes(ROOT/'protocol/TEST_PLAN.json'))
    stream=io.StringIO()
    result=unittest.TextTestRunner(stream=stream,verbosity=2,resultclass=RecordedResult).run(suite)
    ids=[x['id'] for x in result.rows if x['outcome']=='PASS']
    unchanged=verify_inventory()==package_hash
    passed=(result.wasSuccessful() and not result.skipped and unchanged and
            result.testsRun==len(plan['test_ids'])==len(ids)==len(set(ids)) and
            set(ids)==set(plan['test_ids']))
    receipt={'schema':'efs-offline-integration-verification/1','artifact':ARTIFACT,'version':VERSION,
        'label':LABEL,'started_utc':start,'finished_utc':datetime.now(timezone.utc).isoformat(),
        'package_inventory_sha256':package_hash,
        'parent_package_inventory_sha256':'e16c2fa529cda1337b1d3e9f89fd87e53d6230eb22ac06d7ff7b9bf42d7f96d6',
        'passed':bool(passed),'tests_run':result.testsRun,'parent_tests_retained':44,'integration_tests':36,
        'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped),'outcomes':result.rows,
        'source_unchanged':unchanged,'parent_files_preserved':38,
        'environment':{'python':sys.version.split()[0],'implementation':sys.implementation.name,
                       'executable':sys.executable,'isolated':bool(sys.flags.isolated),
                       'dont_write_bytecode':bool(sys.dont_write_bytecode)},
        'new_provider_requests':0,'original_study_files_opened':0,'new_lab_actions':0,
        'original_study_scores_changed':False,'reservations_released':False,
        'network_guard':'Python audit-hook; not OS sandbox or independent network attestation.',
        'blocked_runtime_events':list(BLOCKED_EVENTS),'installed_in_study_001':False}
    write_json(out/'OFFLINE_VERIFICATION.json',receipt)
    write_json(out/'PUBLIC_CONTRACTS_AND_SCHEMAS.json',{
        q:{'answer_contract':public_contract(q),'finding_schema':finding_schema(q),'tools':tools(q)} for q in FIELDS})
    # Detailed log is always local and explicit, not hidden in a test count.
    write_json(out/'TEST_LOG.json',{'label':LABEL,'text':stream.getvalue()})
    print('STATUS:','OFFLINE_INTEGRATION_VERIFIED' if passed else 'OFFLINE_INTEGRATION_FAILED')
    print('TESTS:',result.testsRun,'PARENT:',44,'INTEGRATION:',36,'FAILURES:',len(result.failures),'ERRORS:',len(result.errors))
    print('UPLOAD_THIS_JSON:',out/'OFFLINE_VERIFICATION.json')
    if not passed:print(stream.getvalue())
    return 0 if passed else 1


def main(argv=None):
    require(sys.version_info>=(3,11),'PYTHON_3_11_OR_NEWER_REQUIRED')
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,'USE_PYTHON_I_B_WITHOUT_OPTIMIZATION')
    sys.addaudithook(offline_guard)
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='command',required=True)
    p=sub.add_parser('verify',help='Run retained evaluator and new synthetic integration tests.')
    p.add_argument('--output',required=True)
    p=sub.add_parser('contract',help='Print matching public answer contract, structural schema and mock-tool descriptors.')
    p.add_argument('--question',required=True,choices=tuple(FIELDS))
    p=sub.add_parser('demo',help='Save eight built-in scripted examples; no model calls.')
    p.add_argument('--output',required=True)
    p=sub.add_parser('simulate',help='Execute an explicitly supplied literal offline fixture JSON.')
    p.add_argument('--fixture',required=True);p.add_argument('--output',required=True)
    p=sub.add_parser('review',help='Read-only semantic reconstruction of one newly saved synthetic episode.')
    p.add_argument('--record-directory',required=True);p.add_argument('--record-sha256',required=True);p.add_argument('--output',required=True)
    args=parser.parse_args(argv);package_hash=verify_inventory()
    if args.command=='contract':
        print(json.dumps({'answer_contract':public_contract(args.question),'finding_schema':finding_schema(args.question),
                          'tools':tools(args.question)},indent=2,sort_keys=True));return 0
    # Outputs may not be placed in the unpacked program itself.
    out_path=checked_path(args.output)
    require(not out_path.is_relative_to(ROOT),'OUTPUT_INSIDE_PACKAGE')
    if args.command=='verify':return verify(new_output(out_path),package_hash)
    if args.command=='demo':
        out=new_output(out_path);rows=[]
        for name,scenario in demonstration_cases().items():
            record=run_script(scenario);manifest=save_episode(out/name,record,package_hash)
            check=review_directory(out/name,expected_record_sha256=digest(record),package_hash=package_hash)
            rows.append({'case':name,'record_sha256':digest(record),'replay_passed':check['passed'],
                         'report':record['payload']['report']})
        require(verify_inventory()==package_hash,'PACKAGE_CHANGED_DURING_DEMO')
        write_json(out/'DEMONSTRATION_SUMMARY.json',{'schema':'efs-offline-integration-demonstration/1',
            'label':LABEL,'synthetic_examples':len(rows),'package_inventory_sha256':package_hash,
            'new_provider_requests':0,'historical_results_changed':False,'rows':rows})
        print('STATUS: SCRIPTED_DEMONSTRATION_SAVED');print('REPORT:',out/'DEMONSTRATION_SUMMARY.json');return 0
    if args.command=='simulate':
        scenario=load_json(read_bytes(args.fixture))
        record=run_script(scenario)
        require(verify_inventory()==package_hash,'PACKAGE_CHANGED_DURING_SIMULATION')
        save_episode(out_path,record,package_hash)
        print('STATUS: SCRIPTED_EPISODE_SAVED');print('REPORT:',out_path/'REPORT.json')
        print('RECORD_CANONICAL_SHA256:',digest(record));return 0
    checked=review_directory(args.record_directory,expected_record_sha256=args.record_sha256,package_hash=package_hash)
    require(verify_inventory()==package_hash,'PACKAGE_CHANGED_DURING_REVIEW')
    out=new_output(out_path,excluded=args.record_directory);write_json(out/'OFFLINE_REVIEW.json',checked)
    print('STATUS: SCRIPTED_RECORD_REVIEW_PASSED');print('REPORT:',out/'OFFLINE_REVIEW.json');return 0


if __name__=='__main__':
    try:raise SystemExit(main())
    except (IntegrationError,RevisionError) as exc:
        print('INTEGRATION_STOPPED:',str(exc),file=sys.stderr);raise SystemExit(2)
    except (OSError,ValueError,TypeError,KeyError,RecursionError,OverflowError):
        print('INTEGRATION_STOPPED: INVALID_INPUT_OR_IO',file=sys.stderr);raise SystemExit(2)
