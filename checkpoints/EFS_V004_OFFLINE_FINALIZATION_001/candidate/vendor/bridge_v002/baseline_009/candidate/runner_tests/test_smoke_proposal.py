"""The inert twelve-cell protocol has authored field-specific expected answers."""
import base64
import hashlib
import unittest
from efs_runner import ROOT
from efs_runner.review import export_review
from .support import *


class SmokeProposalTests(unittest.TestCase):
    def test_disabled_twelve_cells_have_pinned_fixtures_and_authored_expectations(self):
        manifest=load_json((ROOT/'protocol/SMOKE_MANIFEST.json').read_bytes())
        self.assertIs(manifest['enabled'],False)
        self.assertIs(manifest['offline_rehearsal_only'],True)
        self.assertEqual(manifest['authorization'],'PENDING_SEPARATE_OWNER_REVIEW')
        self.assertIs(manifest['fixtures_frozen'],True)
        self.assertEqual(len(manifest['cells']),12)
        self.assertEqual({(c['question'],c['representation']) for c in manifest['cells']},
                         {(q,r) for q in ('invocation','write','corroboration','carrier_literal') for r in ('RAW','CANON','SEM')})
        for cell in manifest['cells']:
            with self.subTest(cell=cell['id']),Workspace() as root:
                raw=(ROOT/cell['fixture']).read_bytes()
                self.assertEqual(len(raw),cell['fixture_bytes'])
                self.assertEqual(hashlib.sha256(raw).hexdigest(),cell['fixture_sha256'])
                fixture=load_json(raw)
                t,out,r=execute(root,fixture['scenario'],[base64.b64decode(x,validate=True) for x in fixture['response_bodies_base64']])
                self.assertEqual(len(t.requests),3)
                self.assertEqual(r['state']['findings'],[cell['expected_finding']])
                self.assertEqual(r['_final']['finding'],cell['expected_finding'])
                self.assertEqual(r['terminal'],cell['expected_terminal'])
                self.assertEqual(r['state']['disposition'],cell['expected_disposition'])
                report=export_review(root/'run',out['manifest_sha256'],root/'review')['baseline_report']
                self.assertEqual(report['final_assessment']['assessment']['contract_conformant'],cell['expected_contract_conformant'])
                self.assertEqual(len(report['saved_findings']),1)
                self.assertIs(report['saved_findings'][0]['assessment']['contract_conformant'],True)
                if cell['id']=='carrier_literal_SEM':
                    self.assertEqual(cell['field_answerability'],{'recorded_user_agent':'REMOVED_BY_POLICY'})
