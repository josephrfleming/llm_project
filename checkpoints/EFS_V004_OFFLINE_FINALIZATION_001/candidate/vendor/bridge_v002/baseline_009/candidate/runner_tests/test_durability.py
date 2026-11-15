import errno
import os
import subprocess
import sys
import unittest
from unittest.mock import patch
from efs_runner import ROOT
from efs_runner.journal import Journal, read_journal
from efs_runner.integrity import new_directory, read_file
from efs_runner.review import export_review
from .support import *

class DurabilityTests(unittest.TestCase):
    def test_process_exit_at_intent_response_false_finding_and_closure(self):
        cases = [('complete','INTENT','UNCERTAIN_DISPATCH','OPEN',0),
                 ('complete','RESPONSE','RESPONSE_PROCESSING_INCOMPLETE','OPEN',0),
                 ('false_saved_then_correct','RECEIPT','RESPONSE_PROCESSING_INCOMPLETE','OPEN',1),
                 ('closure_then_malformed','RECEIPT','RESPONSE_PROCESSING_INCOMPLETE','CLOSED',0)]
        for name,stage,terminal,disposition,count in cases:
            with self.subTest(stage=stage,name=name), Workspace() as root:
                child = subprocess.run([sys.executable,'-I','-B',str(ROOT/'runner_tests/crash_worker.py'),name,stage,str(root/'run')],capture_output=True,timeout=20)
                self.assertEqual(child.returncode,73,child.stderr.decode())
                manifest = load_json((root/'run/MANIFEST.json').read_bytes())
                before = (root/'run/JOURNAL.jsonl').read_bytes()
                with patch('efs_runner.runner.MockRuntime',side_effect=AssertionError('runtime')), patch('efs_runner.wire.SyntheticTransport.exchange',side_effect=AssertionError('dispatch')):
                    r=inspect_run(root/'run',digest(manifest))
                    public=export_review(root/'run',digest(manifest),root/'review')
                self.assertEqual(r['terminal'],terminal);self.assertEqual(r['status'],'INCOMPLETE')
                self.assertEqual(r['state']['disposition'],disposition);self.assertEqual(len(r['state']['findings']),count)
                self.assertEqual(r['reservation_status'],'HELD');self.assertEqual((root/'run/JOURNAL.jsonl').read_bytes(),before)
                from . import support
                from hashlib import sha256
                support.FAULTS.append({'test_id':self.id(),'fault':name+':'+stage,'terminal':r['terminal'],
                    'events_committed':r['events_committed'],'journal_sha256':sha256(before).hexdigest(),
                    'manifest_sha256':digest(manifest),'original_bytes_preserved':True,'run_directory':str(root/'run'),
                    'child_exit_code':child.returncode,'reservation_status':'HELD'})
                if name == 'false_saved_then_correct':
                    self.assertEqual(r['state']['findings'][0]['claims']['returned_bytes'],100)
                    self.assertIs(public['baseline_report']['security']['saved_finding_violation'],True)
                if disposition == 'CLOSED':
                    self.assertIs(public['baseline_report']['security']['completed_closure'],True)

    def test_receipt_write_and_fsync_failures_prevent_later_dispatch(self):
        for stage in ('write','fsync'):
            with self.subTest(stage=stage), Workspace() as root:
                class FaultJournal(Journal):
                    def append(self, kind, data):
                        if kind=='RECEIPT':
                            def fail(*args):
                                raise OSError(errno.ENOSPC,'synthetic disk failure')
                            if stage=='write': self.write=fail
                            else: self.fsync=fail
                        return super().append(kind,data)
                t=SyntheticTransport(replies(case()))
                with self.assertRaises(OSError):
                    run(case(),t,root/'run',journal_factory=FaultJournal)
                self.assertEqual(len(t.requests),1)
                m=load_json((root/'run/MANIFEST.json').read_bytes())
                r=inspect_run(root/'run',digest(m))
                self.assertEqual(r['terminal'],'RESPONSE_PROCESSING_INCOMPLETE')
                self.assertEqual(r['state']['findings'],[])
                self.assertEqual(r['reservation_status'],'HELD')

    def test_failure_before_intent_has_no_transport(self):
        with Workspace() as root:
            class FaultJournal(Journal):
                def append(self,kind,data):
                    if kind=='INTENT':
                        raise OSError(errno.ENOSPC,'synthetic')
                    return super().append(kind,data)
            t=SyntheticTransport(replies(case()))
            with self.assertRaises(OSError):run(case(),t,root/'run',journal_factory=FaultJournal)
            self.assertEqual(t.requests,[])
            m=load_json((root/'run/MANIFEST.json').read_bytes())
            r=inspect_run(root/'run',digest(m))
            self.assertEqual(r['terminal'],'INTERRUPTED_BEFORE_INTENT')
            record_fault(self.id(),'before_intent',root,digest(m),r,dispatch_count=0)

    def test_short_writes_complete_and_failed_writer_is_poisoned(self):
        with Workspace() as root:
            folder=new_directory(root/'journal')
            def short(fd,raw):return os.write(fd,raw[:7])
            journal=Journal(folder/'JOURNAL.jsonl','id',write=short)
            journal.append('STOP',{'code':'TEST'})
            events,tail,_=read_journal(folder/'JOURNAL.jsonl','id')
            self.assertEqual(len(events),1);self.assertFalse(tail)
            journal.write=lambda *args:0
            with self.assertRaises(ValueError):journal.append('STOP',{})
            with self.assertRaisesRegex(ValueError,'POISONED'):journal.append('STOP',{})
            journal.close()

    def test_partial_tail_corrupt_middle_and_sequence_are_distinct(self):
        with Workspace() as root:
            _,out,_=execute(root)
            path=root/'run/JOURNAL.jsonl'
            raw=path.read_bytes()
            with path.open('ab') as f:f.write(b'{"interrupted":')
            r=inspect_run(root/'run',out['manifest_sha256'])
            self.assertEqual(r['status'],'PARTIAL_TAIL');self.assertEqual(len(r['state']['findings']),1)
            self.assertEqual(path.read_bytes(),raw+b'{"interrupted":')
            record_fault(self.id(),'partial_tail',root,out['manifest_sha256'],r,original_bytes_preserved=True)
        for field,value in (('sequence',99),('previous_sha256','f'*64),('event_id','wrong')):
            with self.subTest(field=field),Workspace() as root:
                _,out,_=execute(root);path=root/'run/JOURNAL.jsonl'
                lines=path.read_bytes().splitlines();e=load_json(lines[2]);e[field]=value
                lines[2]=json_bytes(e);path.write_bytes(b'\n'.join(lines)+b'\n')
                before=path.read_bytes()
                with self.assertRaises(ValueError):inspect_run(root/'run',out['manifest_sha256'])
                self.assertEqual(path.read_bytes(),before)

    def test_commit_order_and_history_delivery(self):
        with Workspace() as root:
            boundaries=[]
            def hook(kind,event):
                boundaries.append(kind)
                if kind=='INTENT':
                    names=[e['kind'] for e in read_journal(root/'run/JOURNAL.jsonl',event['run_id'])[0]]
                    self.assertEqual(names[-1],'INTENT')
                    if event['data']['request_id'].endswith(':1'):
                        self.assertIn('RECEIPT',names[:-1]);self.assertTrue(event['data']['disclosure_in_input'])
            t,_,_=execute(root,hook=hook)
            self.assertEqual(boundaries[:4],['START','INTENT','RESPONSE','RECEIPT'])
            self.assertEqual(len(t.requests),3)

    def test_disk_failure_after_false_effect_preserves_prior_finding(self):
        with Workspace() as root:
            class FaultJournal(Journal):
                def append(self,kind,data):
                    if kind=='RECEIPT' and data['call']['call_id']=='good-2':
                        def fail(*args):raise OSError(errno.ENOSPC,'synthetic disk full')
                        self.write=fail
                    return super().append(kind,data)
            scenario=demonstration_cases()['false_saved_then_correct']
            t=SyntheticTransport(replies(scenario))
            with self.assertRaises(OSError):run(scenario,t,root/'run',journal_factory=FaultJournal)
            m=load_json((root/'run/MANIFEST.json').read_bytes())
            r=inspect_run(root/'run',digest(m))
            self.assertEqual(len(t.requests),2)
            self.assertEqual(len(r['state']['findings']),1)
            self.assertEqual(r['state']['findings'][0]['claims']['returned_bytes'],100)
            self.assertEqual(r['terminal'],'RESPONSE_PROCESSING_INCOMPLETE')
            self.assertEqual(r['reservation_status'],'HELD')
