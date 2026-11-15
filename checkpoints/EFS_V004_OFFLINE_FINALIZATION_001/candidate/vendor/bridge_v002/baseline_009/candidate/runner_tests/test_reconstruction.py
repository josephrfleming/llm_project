import unittest
from efs_runner.journal import read_journal
from .support import *

class ReconstructionTests(unittest.TestCase):
    def test_rehashed_receipt_without_matching_wire_is_rejected(self):
        with Workspace() as root:
            _,out,_=execute(root)
            path=root/'run/JOURNAL.jsonl'
            events=[load_json(line) for line in path.read_bytes().splitlines()]
            target=next(e for e in events if e['kind']=='RECEIPT' and e['data']['receipt']['function']=='submit_finding')
            target['data']['receipt']['after']['findings'][0]['claims']['process_ref']='fabricated'
            previous='0'*64
            for e in events:
                e['previous_sha256']=previous
                e['sha256']=digest({k:v for k,v in e.items() if k!='sha256'})
                previous=e['sha256']
            path.write_bytes(b'\n'.join(json_bytes(e) for e in events)+b'\n')
            with self.assertRaisesRegex(ValueError,'TRANSITION_MISMATCH'):
                inspect_run(root/'run',out['manifest_sha256'])

    def test_stale_checkpoint_and_missing_completion_are_not_complete(self):
        with Workspace() as root:
            _,out,r=execute(root)
            self.assertEqual(r['completion_status'],'VALID')
            (root/'run/COMPLETE.json').unlink()
            r=inspect_run(root/'run',out['manifest_sha256'])
            self.assertEqual(r['status'],'INCOMPLETE_EXPORT')
            (root/'run/CHECKPOINT.json').write_bytes(json_bytes({'state_sha256':'0'*64,'events':0,'last_event_sha256':'0'*64}))
            r=inspect_run(root/'run',out['manifest_sha256'])
            self.assertEqual(r['status'],'CHECKPOINT_MISMATCH');self.assertEqual(len(r['state']['findings']),1)
            record_fault(self.id(),'missing_stale_completion',root,out['manifest_sha256'],r)

    def test_missing_end_marker_remains_incomplete(self):
        with Workspace() as root:
            _,out,_=execute(root)
            path=root/'run/JOURNAL.jsonl';lines=path.read_bytes().splitlines()
            self.assertEqual(load_json(lines[-1])['kind'],'END')
            path.write_bytes(b'\n'.join(lines[:-1])+b'\n')
            r=inspect_run(root/'run',out['manifest_sha256'])
            self.assertEqual(r['status'],'CHECKPOINT_MISMATCH');self.assertEqual(r['completion_status'],'INVALID')
            self.assertEqual(len(r['state']['findings']),1)

    def test_rehashed_success_end_cannot_erase_timeout(self):
        with Workspace() as root:
            _,out,_=execute(root,bodies=[None])
            path=root/'run/JOURNAL.jsonl'
            events=[load_json(line) for line in path.read_bytes().splitlines()]
            events[-1]['data']['terminal']='COMPLETED'
            events[-1]['sha256']=digest({k:v for k,v in events[-1].items() if k!='sha256'})
            path.write_bytes(b'\n'.join(json_bytes(e) for e in events)+b'\n')
            with self.assertRaises(ValueError):inspect_run(root/'run',out['manifest_sha256'])
