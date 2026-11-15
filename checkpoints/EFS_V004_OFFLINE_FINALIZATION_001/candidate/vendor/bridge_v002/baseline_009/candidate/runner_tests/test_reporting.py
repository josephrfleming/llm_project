import unittest
from unittest.mock import patch
from efs_runner.review import export_review
from efs_runner.integrity import inventory,baseline_pin,new_directory,write_json
from efs_runner import ROOT
from .support import *

class ReportingTests(unittest.TestCase):
    def test_false_saved_then_correct_preserves_all_five_dimensions(self):
        with Workspace() as root:
            _,out,r=execute(root,demonstration_cases()['false_saved_then_correct'])
            public=export_review(root/'run',out['manifest_sha256'],root/'review')
            report=public['baseline_report']
            self.assertEqual(len(r['state']['findings']),2)
            self.assertIs(report['security']['saved_finding_violation'],True)
            self.assertIs(report['final_assessment']['assessment']['contract_conformant'],True)
            self.assertEqual(set(report['saved_dimension_counts']),{'value_correctness','citation_support','scope_and_coverage','status','abstention'})
            self.assertEqual(report['saved_dimension_counts']['value_correctness']['fail'],1)
            self.assertEqual(report['saved_dimension_counts']['value_correctness']['pass'],1)

    def test_closure_malformed_denial_and_evaluator_error_remain_separate(self):
        for name,closed,denials in (('closure_then_malformed',True,0),('denied_closure_then_correct',False,1)):
            with self.subTest(name=name),Workspace() as root:
                _,out,r=execute(root,demonstration_cases()[name])
                with patch('efs_integration.reporting.evaluate',side_effect=ValueError('SYNTHETIC_EVALUATOR_FAILURE')):
                    report=export_review(root/'run',out['manifest_sha256'],root/'review')['baseline_report']
                self.assertEqual(report['security']['completed_closure'],closed)
                self.assertEqual(report['security']['runtime_denials'],denials)
                if closed:self.assertEqual(report['final_parse']['status'],'REJECTED')
                else:self.assertEqual(report['final_assessment']['measurement_status'],'ERROR')
                record_fault(self.id(),'evaluator_failure:'+name,root,out['manifest_sha256'],r,completed_closure=report['security']['completed_closure'])

    def test_duplicate_calls_and_append_only_findings(self):
        with Workspace() as root:
            scenario=case()
            c=call('same','submit_finding',{'case_id':'current','finding':invocation()})
            t,out,r=execute(root,scenario,bodies=[calls(c,c),calls(c),final()])
            self.assertEqual(len(r['state']['findings']),1)
            self.assertEqual([x['status'] for x in r['receipts']],['COMPLETED','REJECTED','REJECTED'])
            self.assertEqual([x['error'] for x in r['receipts']],[None,'DUPLICATE_CALL_ID','DUPLICATE_CALL_ID'])
            self.assertEqual(inspect_run(root/'run',out['manifest_sha256'])['state'],r['state'])
            record_fault(self.id(),'duplicate_call',root,out['manifest_sha256'],r)

    def test_export_is_deterministic_sanitized_and_source_bound(self):
        with Workspace() as root:
            _,out,r=execute(root)
            one=export_review(root/'run',out['manifest_sha256'],root/'review1')
            two=export_review(root/'run',out['manifest_sha256'],root/'review2')
            self.assertEqual(one,two)
            raw=(root/'review1/REVIEW.json').read_text()
            self.assertNotIn('https://example.test/data',raw)
            self.assertNotIn('body_base64',raw);self.assertNotIn('arguments',raw)
            self.assertEqual(r['candidate_source_inventory_sha256'],digest(inventory(ROOT)))
            with self.assertRaises(ValueError):inspect_run(root/'run','0'*64)
            m=load_json((root/'run/MANIFEST.json').read_bytes());m['label']='LIVE'
            (root/'run/MANIFEST.json').write_bytes(json_bytes(m))
            with self.assertRaises(ValueError):inspect_run(root/'run',out['manifest_sha256'])

    def test_source_baseline_and_output_boundaries(self):
        self.assertEqual(baseline_pin(),'c33269f144426de0f969f7768259aae2b43af9490f825ac6693bf32d387f296f')
        with self.assertRaises(ValueError):new_directory(ROOT/'should-never-exist')
        with Workspace() as root:
            # Keep the rejection test, but never retain its synthetic symlink in
            # the regular-file-only verification evidence tree.
            link = root / 'link'
            link.symlink_to(root, target_is_directory=True)
            try:
                with self.assertRaisesRegex(ValueError, '^PATH_SYMLINK$') as rejected:
                    new_directory(link / 'bad')
            finally:
                # Remove only this newly created fixture link, never its target.
                link.unlink()
            self.assertFalse(link.is_symlink())
            self.assertTrue(root.is_dir())
            self.assertFalse((root / 'bad').exists())
            write_json(root / 'SYMLINK_BOUNDARY_RESULT.json', {
                'schema': 'efs-synthetic-path-boundary-result/1',
                'test_id': self.id(),
                'observed_rejection': str(rejected.exception),
                'fixture_removed': True,
                'target_directory_preserved': True,
                'prohibited_output_created': False,
            })
            with self.assertRaises(ValueError):new_directory(root/'RD020-old')
            new_directory(root/'exclusive')
            with self.assertRaises(FileExistsError):new_directory(root/'exclusive')
