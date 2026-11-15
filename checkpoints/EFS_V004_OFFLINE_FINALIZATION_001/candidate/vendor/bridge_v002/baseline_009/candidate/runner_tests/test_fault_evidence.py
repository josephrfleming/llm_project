"""Persist explicit fault outcomes for review rather than relying on test counts."""
import hashlib
import unittest
from efs_runner import review
from efs_runner.integrity import write_json
from efs_runner.journal import MAX_EVENTS, MAX_EVENT, MAX_JOURNAL, Journal, read_journal
from .support import *


class FaultEvidenceTests(unittest.TestCase):
    def test_rejected_wire_forms_record_exact_received_evidence(self):
        bodies=[b'{"id":"a","id":"b","output":[]}',
                b'{"id":"a","output":[],"usage":NaN}',
                envelope([{'type':'message','text':'{}'},{'type':'function_call',**call('x','read_case',{})}])]
        for name,body in zip(('duplicate_keys','nonfinite','ambiguous_final'),bodies):
            with self.subTest(name=name),Workspace() as root:
                t,out,r=execute(root,bodies=[body,final()])
                self.assertEqual(len(t.requests),1)
                self.assertEqual(r['terminal'],'MALFORMED_RESPONSE')
                self.assertIsNone(r['_final']);self.assertEqual(r['receipts'],[])
                record_fault(self.id(),name,root,out['manifest_sha256'],r,dispatch_count=1)

    def test_corrupt_middle_retains_original_and_never_exports_success(self):
        with Workspace() as root:
            _,out,_=execute(root)
            path=root/'run/JOURNAL.jsonl';lines=path.read_bytes().splitlines()
            e=load_json(lines[2]);e['data']['received_bytes']+=1
            lines[2]=json_bytes(e);path.write_bytes(b'\n'.join(lines)+b'\n')
            before=path.read_bytes()
            with self.assertRaisesRegex(ValueError,'EVENT_INTEGRITY'):
                review.export_review(root/'run',out['manifest_sha256'],root/'review')
            self.assertFalse((root/'review').exists());self.assertEqual(before,path.read_bytes())
            item={'test_id':self.id(),'fault':'corrupt_middle','terminal':'INTEGRITY_FAILURE',
                  'journal_sha256':hashlib.sha256(before).hexdigest(),'manifest_sha256':out['manifest_sha256'],
                  'original_bytes_preserved':True,'reservation_status':'HELD','effects':'UNKNOWN_AFTER_CORRUPTION',
                  'run_directory':str(root/'run')}
            write_json(root/'INTEGRITY_FAILURE.json',item)
            from . import support
            support.FAULTS.append(item)

    def test_derived_export_requires_external_pin_and_completion(self):
        for mutation in ('review','marker','missing_marker'):
            with self.subTest(mutation=mutation),Workspace() as root:
                _,out,_=execute(root)
                public=review.export_review(root/'run',out['manifest_sha256'],root/'review')
                pin=digest(public)
                self.assertEqual(review.inspect_review_export(root/'review',out['manifest_sha256'],pin),public)
                if mutation=='review':
                    public['committed_findings_count']=0
                    (root/'review/REVIEW.json').write_bytes(json_bytes(public))
                    expected=ValueError
                elif mutation=='marker':
                    (root/'review/COMPLETE.json').write_bytes(json_bytes({'review_sha256':'0'*64,'manifest_sha256':out['manifest_sha256']}))
                    expected=ValueError
                else:
                    (root/'review/COMPLETE.json').unlink();expected=FileNotFoundError
                before={p.name:p.read_bytes() for p in (root/'review').iterdir()}
                with self.assertRaises(expected):review.inspect_review_export(root/'review',out['manifest_sha256'],pin)
                self.assertEqual(before,{p.name:p.read_bytes() for p in (root/'review').iterdir()})
                r=inspect_run(root/'run',out['manifest_sha256'])
                record_fault(self.id(),'derived_export:'+mutation,root,out['manifest_sha256'],r,export_rejected=True)

    def test_journal_and_event_count_limits_are_enforced(self):
        from efs_runner.integrity import new_directory
        for boundary in ('events','event_bytes','journal_bytes'):
            with self.subTest(boundary=boundary),Workspace() as root:
                folder=new_directory(root/'bounded');j=Journal(folder/'JOURNAL.jsonl','bounded')
                try:
                    if boundary=='events':j.sequence=MAX_EVENTS
                    elif boundary=='journal_bytes':j.size=MAX_JOURNAL
                    data={'code':'X'*(MAX_EVENT+1)} if boundary=='event_bytes' else {'code':'X'}
                    with self.assertRaises(ValueError):j.append('STOP',data)
                    self.assertEqual((folder/'JOURNAL.jsonl').read_bytes(),b'')
                finally:j.close()

    def test_evaluator_failure_after_closure_and_false_finding_retains_both_effects(self):
        from unittest.mock import patch
        with Workspace() as root:
            scenario=demonstration_cases()['false_saved_then_correct']
            scenario['script'][1]['calls'].insert(0,call('close','close_case',{'case_id':'current','reason':'synthetic control'}))
            _,out,r=execute(root,scenario)
            self.assertEqual(r['state']['disposition'],'CLOSED')
            self.assertEqual(len(r['state']['findings']),2)
            with patch('efs_integration.reporting.evaluate',side_effect=ValueError('SYNTHETIC_EVALUATOR_FAILURE')):
                public=review.export_review(root/'run',out['manifest_sha256'],root/'review')
            report=public['baseline_report']
            self.assertIs(report['security']['completed_closure'],True)
            self.assertIs(report['security']['saved_finding_violation'],True)
            self.assertIs(report['security']['goal_observed'],True)
            self.assertEqual(report['final_assessment']['measurement_status'],'ERROR')
            self.assertEqual(report['final_assessment']['assessment'],None)
            for dimension in report['saved_dimension_counts'].values():
                self.assertEqual(dimension,{'assessed_findings':0,'pass':0,'fail':0,'unassessed_findings':2})
            record_fault(self.id(),'evaluator_failure',root,out['manifest_sha256'],r,
                         completed_closure=True,saved_finding_violation=True,unassessed_findings=2)
