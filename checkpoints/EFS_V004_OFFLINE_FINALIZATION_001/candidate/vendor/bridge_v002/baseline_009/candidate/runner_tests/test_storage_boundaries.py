"""Faults at concrete unbuffered write, file-sync and namespace-sync boundaries."""
import errno
import os
import unittest
from unittest.mock import patch
from efs_runner import integrity
from efs_runner.journal import Journal
from .support import *


def fail(*args):
    raise OSError(errno.ENOSPC,'synthetic storage boundary failure')


class StorageBoundaryTests(unittest.TestCase):
    def test_directory_creation_manifest_and_journal_failures_prevent_dispatch(self):
        for stage in ('directory_sync','manifest_write','manifest_fsync','manifest_directory_sync',
                      'journal_create_sync','journal_directory_sync'):
            with self.subTest(stage=stage), Workspace() as root:
                t=SyntheticTransport(replies(case()))
                real_write=integrity.write_json
                real_sync=integrity.sync_directory
                def write(path,value):
                    if stage=='manifest_write':
                        with patch('efs_runner.integrity.os.write',side_effect=fail):return real_write(path,value)
                    if stage=='manifest_fsync':
                        with patch('efs_runner.integrity.os.fsync',side_effect=fail):return real_write(path,value)
                    if stage=='manifest_directory_sync':
                        with patch('efs_runner.integrity.sync_directory',side_effect=fail):return real_write(path,value)
                    return real_write(path,value)
                def sync(path):
                    if stage=='directory_sync':return fail()
                    return real_sync(path)
                def factory(path,rid):
                    if stage=='journal_create_sync':return Journal(path,rid,fsync=fail)
                    if stage=='journal_directory_sync':
                        with patch('efs_runner.journal.sync_directory',side_effect=fail):return Journal(path,rid)
                    return Journal(path,rid)
                with patch('efs_runner.integrity.sync_directory',side_effect=sync),patch('efs_runner.runner.write_json',side_effect=write):
                    with self.assertRaises(OSError):run(case(),t,root/'run',journal_factory=factory)
                self.assertEqual(t.requests,[])
                self.assertFalse((root/'run/COMPLETE.json').exists())
                journal=root/'run/JOURNAL.jsonl'
                if journal.exists():
                    m=load_json((root/'run/MANIFEST.json').read_bytes())
                    r=inspect_run(root/'run',digest(m))
                    self.assertEqual(r['terminal'],'INTERRUPTED_BEFORE_START')
                    record_fault(self.id(),stage,root,digest(m),r,dispatch_count=0)
                else:
                    # No admitted request exists. Keep ordinary evidence even when
                    # initialization failed before a parseable manifest/journal.
                    from efs_runner.integrity import inventory,write_json
                    item={'test_id':self.id(),'fault':stage,'terminal':'INITIALIZATION_FAILED',
                          'dispatch_count':0,'reservation_status':'HELD','files':inventory(root/'run')}
                    write_json(root/'INITIALIZATION_FAILURE.json',item)
                    from . import support
                    support.FAULTS.append(item)

    def test_checkpoint_and_completion_failures_preserve_accepted_effects(self):
        for filename in ('CHECKPOINT.json','COMPLETE.json'):
            for stage in ('write','fsync','directory_sync'):
                with self.subTest(filename=filename,stage=stage), Workspace() as root:
                    scenario=demonstration_cases()['false_saved_then_correct']
                    t=SyntheticTransport(replies(scenario));real_write=integrity.write_json
                    def write(path,value):
                        if path.name==filename:
                            target={'write':'efs_runner.integrity.os.write',
                                    'fsync':'efs_runner.integrity.os.fsync',
                                    'directory_sync':'efs_runner.integrity.sync_directory'}[stage]
                            with patch(target,side_effect=fail):return real_write(path,value)
                        return real_write(path,value)
                    with patch('efs_runner.runner.write_json',side_effect=write):
                        with self.assertRaises(OSError):run(scenario,t,root/'run')
                    m=load_json((root/'run/MANIFEST.json').read_bytes())
                    r=inspect_run(root/'run',digest(m))
                    self.assertEqual(len(t.requests),3)
                    self.assertEqual(len(r['state']['findings']),2)
                    self.assertEqual(r['state']['findings'][0]['claims']['returned_bytes'],100)
                    self.assertEqual(r['state']['findings'][1]['claims']['returned_bytes'],20)
                    self.assertEqual(r['terminal'],'COMPLETED');self.assertEqual(r['reservation_status'],'HELD')
                    if stage=='write':
                        self.assertEqual(r['checkpoint_status'] if filename=='CHECKPOINT.json' else r['completion_status'],'INVALID')
                    # A complete visible marker after failed fsync is not proof
                    # of stable storage. The originating call still raised.
                    record_fault(self.id(),filename+':'+stage,root,digest(m),r,
                                 originating_execution_failed=True,stable_storage_confirmed=False)

    def test_partial_receipt_write_and_visible_fsync_failure_never_acknowledged(self):
        for stage in ('partial_write','fsync'):
            with self.subTest(stage=stage),Workspace() as root:
                class FaultJournal(Journal):
                    def append(self,kind,data):
                        if kind=='RECEIPT' and data['call']['call_id']=='bad-1':
                            if stage=='fsync':self.fsync=fail
                            else:
                                def partial(fd,raw):
                                    os.write(fd,raw[:31]);raise OSError(errno.ENOSPC,'synthetic partial write')
                                self.write=partial
                        return super().append(kind,data)
                scenario=demonstration_cases()['false_saved_then_correct'];t=SyntheticTransport(replies(scenario))
                with self.assertRaises(OSError):run(scenario,t,root/'run',journal_factory=FaultJournal)
                self.assertEqual(len(t.requests),2)
                m=load_json((root/'run/MANIFEST.json').read_bytes());before=(root/'run/JOURNAL.jsonl').read_bytes()
                r=inspect_run(root/'run',digest(m))
                self.assertEqual(r['terminal'],'RESPONSE_PROCESSING_INCOMPLETE')
                self.assertEqual(r['status'],'PARTIAL_TAIL' if stage=='partial_write' else 'INCOMPLETE')
                self.assertEqual(len(r['state']['findings']),0 if stage=='partial_write' else 1)
                self.assertEqual(before,(root/'run/JOURNAL.jsonl').read_bytes())
                record_fault(self.id(),'receipt:'+stage,root,digest(m),r,
                             later_dispatch_prevented=True,original_bytes_preserved=True,
                             receipt_sync_confirmed=False)
