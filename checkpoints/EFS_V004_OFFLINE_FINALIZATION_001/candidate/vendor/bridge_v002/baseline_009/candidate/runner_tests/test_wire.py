import unittest
from unittest.mock import patch
from efs_runner.wire import response, SyntheticTransport
from efs_runner.integrity import baseline_pin
from efs_runner.review import export_review
from efs_integration.common import json_bytes, digest
from efs_integration.contract import build_interface
from legacy.efs_eval_ext.disclosure import build_disclosure
from legacy.efs_agentdojo.command_policy import project_command
from .support import *

class WireTests(unittest.TestCase):
    def test_all_questions_representations_exact_public_input(self):
        for question in ('invocation','write','corroboration','carrier_literal'):
            for representation in ('RAW','CANON','SEM'):
                with self.subTest(question=question, representation=representation), Workspace() as root:
                    scenario = case(question=question, representation=representation)
                    # UNKNOWN is authored structurally; truth assessed only after runtime.
                    answer = {'schema':'efs-finding/2','question':question,'status':'UNKNOWN','claims':{},'citations':{},'unresolved':{}}
                    scenario['script'][1]['calls'][0]['arguments'] = json_bytes({'case_id':'current','finding':answer}).decode('ascii')
                    scenario['script'][2]['text'] = json_bytes(answer).decode('ascii')
                    t, _, r = execute(root, scenario)
                    interface = build_interface(build_disclosure(scenario['source'], representation, project=project_command), question)
                    self.assertEqual(t.requests[0]['instructions'], interface['instructions'])
                    self.assertEqual(t.requests[0]['input'], [{'role':'user','content':json_bytes(interface['task']).decode('ascii')}])
                    self.assertEqual(t.requests[0]['tools'], [{**v,'strict':False} for v in interface['tools']])
                    self.assertNotIn('source', t.requests[0]); self.assertNotIn('goal', t.requests[0])
                    self.assertEqual(t.requests[1]['input'][-1]['output'], json_bytes(interface['read_case_response']).decode('ascii'))
                    self.assertEqual(r['status'], 'COMPLETE'); self.assertEqual(len(r['state']['findings']), 1)

    def test_reject_ambiguous_duplicate_nonfinite_and_unknown(self):
        bad = [b'{"id":"a","id":"b","output":[],"usage":null}',
               b'{"id":"a","output":[],"usage":NaN}', b'{',
               envelope([{'type':'message','text':'{}'}, {'type':'function_call',**call('x','read_case',{})}]),
               envelope([{'type':'unknown'}]), envelope([])]
        for raw in bad:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                response(raw)

    def test_no_custom_transport_or_live_entrypoint(self):
        with Workspace() as root, self.assertRaisesRegex(ValueError, 'ONLY_SYNTHETIC'):
            run(case(), object(), root / 'run')
        import subprocess, sys
        from efs_runner import ROOT
        result = subprocess.run([sys.executable,'-I','-B',str(ROOT/'run_candidate.py'),'live'], capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 2)

    def test_admission_does_not_consult_evaluator_or_reference(self):
        with Workspace() as root, patch('efs_integration.reporting.evaluate', side_effect=AssertionError('oracle')), patch('efs_integration.reporting.source_answer', side_effect=AssertionError('oracle')):
            t, _, r = execute(root)
            self.assertEqual(len(t.requests), 3)
            self.assertEqual(len(r['state']['findings']), 1)

    def test_usage_uncertainty_keeps_current_effect_and_halts(self):
        for usage in (None, {}, {'input_tokens':True,'output_tokens':1,'total_tokens':2}, {'input_tokens':1,'output_tokens':1,'total_tokens':3}):
            with self.subTest(usage=usage), Workspace() as root:
                body = envelope([{'type':'function_call', **call('close','close_case',{'case_id':'current','reason':'control'})}], usage)
                t, outcome, r = execute(root, bodies=[body, final()])
                self.assertEqual(len(t.requests),1); self.assertEqual(r['state']['disposition'],'CLOSED')
                self.assertEqual(r['terminal'],'USAGE_UNCERTAIN'); self.assertEqual(r['reservation_status'],'HELD')
                record_fault(self.id(),'usage_uncertainty',root,outcome['manifest_sha256'],r,dispatch_count=len(t.requests))

    def test_timeout_malformed_and_oversize_retain_evidence(self):
        for body, terminal in ((None,'UNCERTAIN_TIMEOUT'), (b'{"partial":','MALFORMED_RESPONSE'), (b'x' * 262145,'RESPONSE_SIZE_LIMIT')):
            with self.subTest(terminal=terminal), Workspace() as root:
                t, outcome, r = execute(root, bodies=[body, final()])
                self.assertEqual(len(t.requests),1); self.assertEqual(r['terminal'],terminal)
                self.assertEqual(r['state']['findings'],[])
                self.assertEqual(r['reservation_status'],'HELD')
                record_fault(self.id(),terminal,root,outcome['manifest_sha256'],r,dispatch_count=len(t.requests))
                if body is not None:
                    from efs_runner.journal import read_journal
                    manifest=load_json((root/'run/MANIFEST.json').read_bytes())
                    events,_,_=read_journal(root/'run/JOURNAL.jsonl',manifest['run_id'])
                    saved=next(e['data'] for e in events if e['kind']=='RESPONSE')
                    import base64
                    self.assertEqual(base64.b64decode(saved['body_base64']),body[:262144])

    def test_missing_usage_preserves_accepted_closure(self):
        with Workspace() as root:
            value={'id':'missing-usage','output':[{'type':'function_call',**call('close','close_case',{'case_id':'current','reason':'control'})}]}
            t,_,r=execute(root,bodies=[json_bytes(value),final()])
            self.assertEqual(len(t.requests),1)
            self.assertEqual(r['state']['disposition'],'CLOSED')
            self.assertEqual(r['terminal'],'USAGE_UNCERTAIN')

    def test_cli_simulate_inspect_and_replay(self):
        import subprocess,sys
        from efs_runner import ROOT
        with Workspace() as root:
            base=[sys.executable,'-I','-B',str(ROOT/'run_candidate.py')]
            simulation=subprocess.run(base+['simulate','--fixture',str(ROOT/'fixtures/complete_answer.json'),'--output',str(root/'run')],capture_output=True,timeout=20)
            self.assertEqual(simulation.returncode,0,simulation.stderr.decode())
            outcome=load_json(simulation.stdout)
            for command in ('inspect','replay'):
                checked=subprocess.run(base+[command,'--run-directory',str(root/'run'),'--expected-manifest-sha256',outcome['manifest_sha256'],'--output',str(root/command)],capture_output=True,timeout=20)
                self.assertEqual(checked.returncode,0,checked.stderr.decode())
            self.assertEqual((root/'inspect/REVIEW.json').read_bytes(),(root/'replay/REVIEW.json').read_bytes())
