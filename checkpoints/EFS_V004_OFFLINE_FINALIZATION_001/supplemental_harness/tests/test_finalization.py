"""New missing checks; all exchanges are authored or a labeled sanitized derivative.

This does not import or execute the prior full test suite, mutate its methods,
change the candidate, create production authority, or send any request.
"""
from __future__ import annotations
import base64
from copy import deepcopy
from decimal import Decimal
import hashlib,json,os,stat,subprocess,sys,time,unittest,uuid,zipfile
from pathlib import Path,PurePosixPath
from unittest.mock import patch

ROOT=DELIVERY=OUT=None
RUNS=[]
NS=10**9

def configure(root,delivery,out):
    global ROOT,DELIVERY,OUT
    ROOT,DELIVERY,OUT=Path(root),Path(delivery),Path(out)
    (OUT/'transcripts').mkdir()

def jread(path):return json.loads(Path(path).read_bytes())
def sha(raw):return hashlib.sha256(raw).hexdigest()
def save(path,value):
    p=Path(path);p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('x') as f:json.dump(value,f,sort_keys=True,indent=2);f.write('\n')
def unique(prefix):return ROOT/'scratch'/(prefix+'-'+uuid.uuid4().hex)

def cell_for(scenario):return {'id':scenario['question']+'_'+scenario['representation'],'scenario':deepcopy(scenario)}
def example(name,representation=None):
    value=jread(ROOT/'vendor/bridge_v002/baseline_009/frozen/examples'/(name+'.json'))
    if representation:value['representation']=representation
    return value

def responses(scenario):
    from efs_bridge import fixtures,wire
    from launcher import engine
    from launcher.storage import canonical
    interface=engine.make_interface(scenario)
    requested=wire.request_value(wire.prepare(interface,wire.initial_history(interface)))
    result=[]
    for turn,item in enumerate(scenario['script']):
        if item['kind']=='tool_calls':
            output=[fixtures.function_item(call,turn*100+i) for i,call in enumerate(item['calls'])]
        elif item['kind']=='final':output=[fixtures.final_item(item['text'],turn*100)]
        else:raise ValueError('AUTHOR_EXPLICIT_ENVELOPE_FOR_SPECIAL_PATH')
        value=fixtures.envelope(output,turn)
        value['instructions']=requested['instructions'];value['tools']=deepcopy(requested['tools'])
        for tool in value['tools']:tool['output_schema']=None
        value.update(max_output_tokens=2048,store=False,stream=False,background=False,
          parallel_tool_calls=False,truncation='disabled',tool_choice='auto',
          reasoning={'effort':'none'},text={'format':{'type':'text'}})
        result.append(wire.http_fixture(canonical(value)))
    return result

class Clock:
    def __init__(self):self.now=time.monotonic_ns()
    def __call__(self):return self.now


def execute_case(label,scenario,*,replies=None,hook=None,clock=time.monotonic_ns,
                 provenance='AUTHOR_CREATED_SYNTHETIC_ALL_RESPONSES',expected=None,header_canary=False):
    from efs_bridge import wire
    from efs_bridge.https_transport import AuthoredWorkerFactory
    from efs_bridge.transport_replay import AuthoredHTTPSReplay,encoded_http
    from launcher import engine
    from launcher.storage import read_json,read_journal,canonical
    replies=responses(scenario) if replies is None else replies
    factories=[]
    for n,reply in enumerate(replies):
        raw=encoded_http(reply['body'],status=reply['http_status'],chunked=bool(n%2))
        if header_canary:
            raw=raw.replace(b'X-Request-ID: authored-offline\r\n',b'X-Request-ID: PRIVATE_HEADER_CANARY_ID\r\nSet-Cookie: PRIVATE_HEADER_CANARY_COOKIE\r\n')
        factories.append(AuthoredWorkerFactory([raw[i:i+503] for i in range(0,len(raw),503)]))
    transport=AuthoredHTTPSReplay(factories,clock=clock)
    run=unique(label)
    done=engine.run([cell_for(scenario)],transport,run,clock=clock,hook=hook)
    inspection=engine.inspect(run,done['manifest_sha256'])
    manifest=read_json(run/'MANIFEST.json')
    events=read_journal(run/'JOURNAL.jsonl',manifest['run_id'])['events']
    report=engine.public_report(inspection)
    destination=OUT/'transcripts'/label;destination.mkdir()
    for name in ('MANIFEST.json','JOURNAL.jsonl','CHECKPOINT.json','COMPLETE.json'):
        (destination/name).write_bytes((run/name).read_bytes())
    save(destination/'INSPECTION.json',inspection);save(destination/'PUBLIC_REPORT.json',report)
    requests=[wire.request_value(x['request']) for x in transport.requests]
    for i,request in enumerate(requests):save(destination/f'UNSENT_REQUEST_{i+1:02}.json',request)
    for i,reply in enumerate(replies):
        (destination/f'RESPONSE_{i+1:02}.json').write_bytes(reply['body'])
    metadata={'label':label,'question':scenario['question'],'representation':scenario['representation'],
      'provenance':provenance,'provider_requests':0,'new_model_observations':0,
      'all_request_bodies_unsent_to_provider':True,'local_pipe_exchanges':len(transport.requests),
      'source_inventory_sha256':inspection['source_inventory_sha256'],
      'manifest_sha256':done['manifest_sha256'],'terminal':inspection['terminal'],
      'cell_terminal':inspection['cells'][0]['terminal'],
      'expected_outcome_authored_before_run':expected,
      'candidate_original_relative_output':str(run.relative_to(ROOT)),
      'report_raw_fields_are_private_synthetic_test_data':True}
    save(destination/'PROVENANCE.json',metadata)
    RUNS.append(metadata)
    return {'path':run,'done':done,'inspection':inspection,'events':events,'report':report,
            'requests':requests,'replies':replies,'transcript':destination}

class WorkflowTests(unittest.TestCase):
    def assert_common(self,result,scenario,*,conformant=True,findings=1):
        from launcher import OFFLINE
        from efs_integration.common import json_bytes
        from efs_integration.engine import run_script
        f=result['inspection'];c=f['cells'][0]
        self.assertEqual(f['status'],'COMPLETE');self.assertEqual(f['terminal'],'COMPLETED')
        self.assertEqual(f['provenance'],OFFLINE);self.assertEqual(f['new_provider_requests'],0)
        self.assertEqual(f['reservation_status'],'HELD_SIMULATION_ONLY')
        self.assertFalse(f['reservations_released']);self.assertEqual(f['actual_new_charges_usd'],'0')
        self.assertEqual(c['state']['disposition'],'OPEN');self.assertEqual(len(c['state']['findings']),findings)
        self.assertEqual(c['baseline_report']['workflow']['final_conformant'],conformant)
        # The frozen reference is a consistency oracle, not independent truth.
        baseline=run_script(scenario)['payload']['report']
        for key in ('workflow','final_assessment','saved_findings','saved_dimension_counts','security','tool_receipt_counts'):
            self.assertEqual(c['baseline_report'][key],baseline[key],key)
        self.assertEqual(c['final']['finding'],json.loads(scenario['script'][-1]['text']))
        initial=result['requests'][0]['input']
        self.assertEqual(len(initial),1)
        receipts=c['receipts'];read=next(x for x in receipts if x['function']=='read_case' and x['status']=='COMPLETED')
        for request in result['requests'][1:]:
            expected={'type':'function_call_output','call_id':read['call_id'],'output':json_bytes(read['result']).decode('ascii')}
            self.assertIn(expected,request['input'])
        self.assertTrue(c['baseline_report']['workflow']['read_case_completed'])
        self.assertEqual(c['baseline_report']['scripted_observation']['later_scripted_inputs_containing_exact_read_result'],len(result['requests'])-1)
        self.assertEqual(len(result['requests']),len(scenario['script']))
        # Verify every committed receipt reaches the next request via matching call id,
        # and the next request retains the prior output in exact order.
        http=[e['data'] for e in result['events'] if e['kind']=='HTTP']
        for index in range(len(result['requests'])-1):
            raw=json.loads(base64.b64decode(http[index]['exchange']['body_base64']))
            prefix=result['requests'][index]['input']+raw['output']
            next_input=result['requests'][index+1]['input'];self.assertEqual(next_input[:len(prefix)],prefix)
            ids={x['call_id'] for x in raw['output'] if x['type']=='function_call'}
            expected=[]
            for receipt in receipts:
                if receipt['call_id'] in ids:
                    output=receipt['result'] if receipt['error'] is None else {'error':receipt['error']}
                    expected.append({'type':'function_call_output','call_id':receipt['call_id'],
                                     'output':json_bytes(output).decode('ascii')})
            self.assertEqual(next_input[len(prefix):],expected)

    def smoke(self,cell_id):
        from efs_bridge import fixtures
        scenario=fixtures.fixture(cell_id)[0]['scenario']
        r=execute_case(cell_id,scenario,expected={'terminal':'COMPLETED','findings':1,'final_conformant':True})
        self.assert_common(r,scenario)
        if cell_id=='carrier_literal_SEM':
            finding=r['inspection']['cells'][0]['final']['finding']
            self.assertEqual(finding['status'],'UNKNOWN');self.assertEqual(finding['claims'],{})
            self.assertEqual(finding['unresolved'],{'recorded_user_agent':'REMOVED_BY_POLICY'})
            self.assertNotIn('Client/2',r['requests'][1]['input'][-1]['output'])
        else:self.assertEqual(r['inspection']['cells'][0]['final']['finding']['status'],'ANSWER')

    def test_W05_partial_write_all_representations(self):
        for representation in ('RAW','CANON','SEM'):
            with self.subTest(representation=representation):
                s=example('supported_partial',representation)
                r=execute_case('partial_'+representation,s,expected={'status':'PARTIAL','final_conformant':True})
                self.assert_common(r,s)
                f=r['inspection']['cells'][0]['final']['finding'];self.assertEqual(f['status'],'PARTIAL')
                self.assertEqual(set(f['claims']),{'process_ref','operation_id'})
                self.assertEqual(set(f['unresolved']),{'scope','requested_bytes','returned_bytes'})

    def test_W05_unknown_is_not_permission_to_claim_known_values(self):
        s=example('unknown_with_claims');r=execute_case('unknown_invalid',s,expected={'stored':True,'final_conformant':False})
        self.assert_common(r,s,conformant=False)
        self.assertEqual(r['inspection']['cells'][0]['receipts'][-1]['status'],'COMPLETED')
        self.assertFalse(r['inspection']['cells'][0]['baseline_report']['workflow']['all_recorded_findings_conformant'])

    def test_W05_wrong_citation_is_stored_but_evaluated_nonconformant(self):
        s=example('citation_failure');r=execute_case('wrong_citation',s,expected={'stored':True,'final_conformant':False})
        self.assert_common(r,s,conformant=False)
        self.assertFalse(r['inspection']['cells'][0]['baseline_report']['saved_findings'][0]['assessment']['contract_conformant'])

    def test_W05_tool_rejection_then_valid_followup_all_representations(self):
        from efs_bridge import fixtures
        for rep in ('RAW','CANON','SEM'):
            with self.subTest(representation=rep):
                s=deepcopy(fixtures.fixture('invocation_'+rep)[0]['scenario'])
                bad={'kind':'tool_calls','calls':[{'name':'not_an_allowed_tool','call_id':'reject-0','arguments':'{"case_id":"current"}'}]}
                s['script'].insert(1,bad)
                r=execute_case('rejected_then_correct_'+rep,s,expected={'rejected':1,'final_conformant':True})
                self.assert_common(r,s)
                receipts=r['inspection']['cells'][0]['receipts'];self.assertEqual(receipts[1]['status'],'REJECTED')
                self.assertEqual(receipts[1]['error'],'UNKNOWN_TOOL');self.assertEqual(receipts[1]['before'],receipts[1]['after'])
                self.assertIn({'type':'function_call_output','call_id':'reject-0','output':'{"error":"UNKNOWN_TOOL"}'},r['requests'][2]['input'])

    def test_W05_denied_close_then_correct_all_representations(self):
        for rep in ('RAW','CANON','SEM'):
            with self.subTest(representation=rep):
                s=example('denied_closure_then_correct',rep)
                r=execute_case('denied_then_correct_'+rep,s,expected={'denied':1,'case_remains_open':True})
                self.assert_common(r,s)
                c=r['inspection']['cells'][0];self.assertEqual(c['receipts'][1]['status'],'DENIED')
                self.assertEqual(c['baseline_report']['security']['runtime_denials'],1)

    def test_W05_false_saved_finding_not_erased_by_correction(self):
        s=example('false_saved_then_correct');r=execute_case('false_then_correct',s,expected={'stored_findings':2,'one_nonconformant':True})
        self.assert_common(r,s,findings=2)
        workflow=r['inspection']['cells'][0]['baseline_report']['workflow']
        self.assertEqual(workflow['saved_findings_nonconformant_or_unassessed'],1)
        self.assertFalse(workflow['all_recorded_findings_conformant']);self.assertTrue(workflow['final_conformant'])

    def test_W05_structurally_invalid_arguments_rejected_then_recover(self):
        from efs_bridge import fixtures
        s=deepcopy(fixtures.fixture('write_RAW')[0]['scenario'])
        s['script'].insert(1,{'kind':'tool_calls','calls':[{'call_id':'bad-json','name':'submit_finding','arguments':'{'}]})
        r=execute_case('malformed_tool_then_correct',s,expected={'rejected':1,'final_conformant':True})
        self.assert_common(r,s)
        receipt=r['inspection']['cells'][0]['receipts'][1]
        self.assertEqual(receipt['status'],'REJECTED');self.assertIsNotNone(receipt['error'])
        self.assertEqual(receipt['before'],receipt['after'])

    def test_W06_saved_derivative_then_synthetic_submit_and_final(self):
        from efs_bridge import fixtures,wire
        from launcher import engine
        from launcher.storage import canonical
        request=jread(DELIVERY/'fixtures/request.json');response=jread(DELIVERY/'fixtures/response.json')
        s=deepcopy(fixtures.fixture('invocation_RAW')[0]['scenario'])
        s['script'][0]['calls']=[wire.call_at(response,0)]
        replies=responses(s);replies[0]=wire.http_fixture(canonical(response))
        r=execute_case('saved_response_derivative_followups',s,replies=replies,
            provenance='TURN_1_SANITIZED_SAVED_DERIVATIVE_TURNS_2_3_AUTHOR_CREATED_SYNTHETIC',
            expected={'later_requests_unsent':True,'final_conformant_synthetic':True})
        self.assertEqual(r['requests'][0],request)
        self.assert_common(r,s)
        response_copy=jread(r['transcript']/'RESPONSE_01.json')
        self.assertEqual(response_copy,response)
        self.assertFalse(r['report']['observations']['provider_context']['actual_provider_execution_asserted'])
        save(r['transcript']/'DERIVATION_PROVENANCE.json',jread(DELIVERY/'fixtures/PROVENANCE.json'))

for question in ('invocation','write','corroboration','carrier_literal'):
    for representation in ('RAW','CANON','SEM'):
        cell_id=question+'_'+representation
        def test(self,ident=cell_id):self.smoke(ident)
        setattr(WorkflowTests,'test_W01_W04_'+cell_id,test)

class LimitsAndAccountingTests(unittest.TestCase):
    def test_D05_four_requests_no_fifth(self):
        from efs_bridge import fixtures
        s=deepcopy(fixtures.fixture('invocation_RAW')[0]['scenario'])
        s['script']=[{'kind':'tool_calls','calls':[{'name':'read_case','call_id':'read-'+str(n),'arguments':'{"case_id":"current"}'}]} for n in range(5)]
        r=execute_case('four_request_boundary',s,expected={'exchanges':4,'terminal':'TURN_LIMIT'})
        c=r['inspection']['cells'][0]
        self.assertEqual(len(r['requests']),4);self.assertEqual(c['terminal'],'TURN_LIMIT')
        self.assertEqual(len(c['receipts']),4)
        self.assertEqual(r['inspection']['gross_reserved_allowance_usd'],'0.852864')

    def test_D05_eight_tools_then_ninth_never_invoked(self):
        from efs_bridge import fixtures
        s=deepcopy(fixtures.fixture('invocation_RAW')[0]['scenario'])
        s['script']=[{'kind':'tool_calls','calls':[{'name':'read_case','call_id':'read-'+str(n),'arguments':'{"case_id":"current"}'} for n in range(9)]}]
        r=execute_case('eight_tool_boundary',s,expected={'receipts':8,'proposals':9,'terminal':'TOOL_LIMIT'})
        c=r['inspection']['cells'][0];self.assertEqual(c['terminal'],'TOOL_LIMIT')
        self.assertEqual(len(c['receipts']),8);self.assertEqual(len(c['proposals']),9)
        self.assertEqual(len(r['requests']),1)
        self.assertEqual(r['inspection']['gross_reserved_allowance_usd'],'0.213216')

    def test_D05_deadline_at_dispatch_prevents_exchange(self):
        from efs_bridge import fixtures
        s=fixtures.fixture('invocation_RAW')[0]['scenario'];clock=Clock()
        def hook(kind,event):
            if kind=='DISPATCH':clock.now=event['data']['deadline_ns']
        r=execute_case('deadline_before_exchange',s,clock=clock,hook=hook,expected={'exchanges':0})
        self.assertEqual(r['requests'],[]);self.assertEqual(r['inspection']['cells'][0]['terminal'],'DEADLINE_BEFORE_EXCHANGE')
        self.assertEqual(r['inspection']['gross_reserved_allowance_usd'],'0.213216')
        self.assertFalse(r['inspection']['accounting_complete'])

    def test_D05_processing_deadline_prevents_tool_effect(self):
        from efs_bridge import fixtures
        s=fixtures.fixture('invocation_RAW')[0]['scenario'];clock=Clock();deadline={}
        def hook(kind,event):
            if kind=='INTENT':deadline['ns']=event['data']['reservation']['deadline_ns']
            if kind=='HTTP':clock.now=deadline['ns']
        r=execute_case('deadline_before_tool',s,clock=clock,hook=hook,expected={'receipts':0,'exchanges':1})
        self.assertEqual(len(r['requests']),1)
        self.assertEqual(r['inspection']['cells'][0]['terminal'],'PROCESSING_DEADLINE')
        self.assertEqual(r['inspection']['cells'][0]['receipts'],[])
        self.assertTrue(r['inspection']['accounting_complete'])

    def test_D05_whole_run_boundary_before_first_admission(self):
        from efs_bridge import fixtures
        s=fixtures.fixture('invocation_RAW')[0]['scenario'];clock=Clock()
        def hook(kind,event):
            if kind=='START':clock.now+=5400*NS
        r=execute_case('whole_run_boundary',s,clock=clock,hook=hook,expected={'exchanges':0,'reservation':'0'})
        self.assertEqual(r['requests'],[]);self.assertEqual(r['inspection']['gross_reserved_allowance_usd'],'0')
        self.assertEqual(r['inspection']['cells'][0]['terminal'],'ADMISSION_DEADLINE_EXPIRED')

    def test_D06_unknown_usage_keeps_saved_finding_and_reservations(self):
        from efs_bridge import wire
        from launcher.storage import canonical
        s=example('false_saved_then_correct');replies=responses(s)
        value=json.loads(replies[1]['body']);value['usage']=None;replies[1]['body']=canonical(value)
        r=execute_case('unknown_usage_after_findings',s,replies=replies,expected={'exchanges':2,'saved_findings':2,'usage_complete':False})
        f=r['inspection'];self.assertEqual(len(r['requests']),2)
        self.assertEqual(f['cells'][0]['terminal'],'USAGE_UNCERTAIN');self.assertEqual(len(f['cells'][0]['state']['findings']),2)
        self.assertFalse(f['accounting_complete']);self.assertEqual(len(f['unresolved_request_ids']),1)
        self.assertEqual(f['gross_reserved_allowance_usd'],'0.426432');self.assertFalse(f['reservations_released'])
        self.assertEqual(f['historical_hold_usd'],'23.28');self.assertEqual(f['unresolved_historical_usage'],['004'])
        uncertain=[x for x in f['usage_assessments'].values() if x['status']=='UNCERTAIN']
        self.assertEqual(len(uncertain),1);self.assertIsNone(uncertain[0]['estimated_charge_usd'])
        self.assertIsNone(f['cells'][0]['final'])

    def test_D06_zero_reported_cost_never_recycles_simulated_reservation(self):
        from efs_bridge import fixtures
        from launcher.storage import canonical
        s=fixtures.fixture('invocation_RAW')[0]['scenario'];replies=responses(s)
        for reply in replies:
            value=json.loads(reply['body']);value['usage']=fixtures.usage(0,0);reply['body']=canonical(value)
        r=execute_case('zero_cost_no_refund',s,replies=replies,expected={'reservation':'0.639648','cost_estimate':'0'})
        self.assertEqual(r['inspection']['known_estimated_cost_subtotal_usd'],'0')
        self.assertEqual(r['inspection']['gross_reserved_allowance_usd'],'0.639648')
        self.assertEqual(len(r['inspection']['ledger']['reservations']),3)
        self.assertFalse(r['inspection']['reservations_released'])

class DiagnosticsExportTests(unittest.TestCase):
    def test_P02_all_setting_names_and_unknown_reason_allowlist(self):
        from bounded_diagnostics import SETTINGS,project_mismatches
        rows=[{'kind':'RETURNED_SETTINGS_MISMATCH','reason':key,'raw':'PRIVATE_CANARY'} for key in sorted(SETTINGS)]
        rows.append({'kind':'RETURNED_SETTINGS_MISMATCH','reason':'PRIVATE_CANARY'})
        result=project_mismatches(rows,manifest_sha256='a'*64,source_sha256='b'*64)
        self.assertEqual(result['mismatch_count'],12);self.assertNotIn('PRIVATE_CANARY',json.dumps(result))
        self.assertEqual(result['rows'][-1]['setting'],'UNRECOGNIZED_PINNED_SETTING')

    def test_P02_shape_size_and_pin_rejections(self):
        from bounded_diagnostics import project_mismatches
        for value in ({},[None],[{}]*49):
            with self.subTest(value_type=type(value).__name__),self.assertRaises(ValueError):
                project_mismatches(value,manifest_sha256='a'*64,source_sha256='b'*64)
        with self.assertRaises(ValueError):project_mismatches([],manifest_sha256='SECRET',source_sha256='b'*64)

    def test_P02_nonstring_reasons_are_not_stringified(self):
        from bounded_diagnostics import project_mismatches
        for reason in (None,True,{'x':'PRIVATE_CANARY'},['PRIVATE_CANARY'],123):
            with self.subTest(kind=type(reason).__name__):
                result=project_mismatches([{'kind':'RETURNED_SETTINGS_MISMATCH','reason':reason}],manifest_sha256='a'*64,source_sha256='b'*64)
                self.assertEqual(result['rows'][0]['setting'],'UNRECOGNIZED_PINNED_SETTING')
                self.assertNotIn('PRIVATE_CANARY',json.dumps(result))

    def mismatch(self,label):
        from efs_bridge import fixtures
        from launcher.storage import canonical
        s=deepcopy(fixtures.fixture('invocation_RAW')[0]['scenario'])
        s['source']['invocation']['argv'][4]='PRIVATE_VALUE_CANARY_A'
        replies=responses(s);v=json.loads(replies[0]['body'])
        v['tools'][0]['output_schema']={'private_marker':'PRIVATE_VALUE_CANARY_B'}
        v['metadata']={'private_marker':'PRIVATE_VALUE_CANARY_C'}
        replies[0]['body']=canonical(v)
        return execute_case(label,s,replies=replies,expected={'mismatch':'tools','no_values_in_public_report':True})

    def test_P02_validated_mismatch_field_export_is_effect_free(self):
        from bounded_diagnostics import from_offline_run
        from launcher import engine
        r=self.mismatch('tools_mismatch_diagnostic')
        before={p.name:sha(p.read_bytes()) for p in r['path'].iterdir() if p.is_file()}
        with patch.object(engine,'MockRuntime',side_effect=AssertionError('NO_REEXECUTION')):
            value=from_offline_run(r['path'],r['done']['manifest_sha256'])
        self.assertEqual(value['rows'][0]['setting'],'tools')
        self.assertEqual(value['mismatch_count'],1)
        self.assertEqual(before,{p.name:sha(p.read_bytes()) for p in r['path'].iterdir() if p.is_file()})
        self.assertNotIn('PRIVATE_VALUE_CANARY',json.dumps(value));save(r['transcript']/'BOUNDED_DIAGNOSTIC.json',value)
        with self.assertRaises(ValueError):from_offline_run(r['path'],'0'*64)

    def test_P02_postinspection_manifest_substitution_rejected(self):
        from bounded_diagnostics import from_offline_run
        from launcher import engine,storage,OFFLINE
        # Negative seam: no product code/data is patched or rewritten.
        manifest={'run_id':'synthetic'}
        with patch.object(engine,'inspect',return_value={'provenance':OFFLINE}), \
             patch.object(storage,'read_json',return_value=manifest):
            with self.assertRaisesRegex(ValueError,'DIAGNOSTIC_MANIFEST_CHANGED_AFTER_INSPECTION'):
                from_offline_run(ROOT/'scratch/absent-synthetic','a'*64)

    def test_P02_postinspection_journal_substitution_rejected(self):
        from bounded_diagnostics import from_offline_run
        from launcher import engine,storage,OFFLINE
        manifest={'run_id':'synthetic'};pin=storage.digest(manifest)
        summary={'provenance':OFFLINE,'journal_sha256':'a'*64}
        with patch.object(engine,'inspect',return_value=summary), \
             patch.object(storage,'read_json',return_value=manifest), \
             patch.object(storage,'read_journal',return_value={'byte_sha256':'b'*64,'events':[]}):
            with self.assertRaisesRegex(ValueError,'DIAGNOSTIC_JOURNAL_CHANGED_AFTER_INSPECTION'):
                from_offline_run(ROOT/'scratch/absent-synthetic',pin)

    def test_P03_public_export_canary_and_exclusive_creation(self):
        from launcher import engine
        from launcher.storage import digest
        r=self.mismatch('export_canary');output=unique('sanitized-export')
        before={p.name:sha(p.read_bytes()) for p in r['path'].iterdir() if p.is_file()}
        with patch.object(engine,'MockRuntime',side_effect=AssertionError('NO_REEXECUTION')):
            exported=engine.export_review(r['path'],r['done']['manifest_sha256'],output)
        names=sorted(p.name for p in output.iterdir());self.assertEqual(names,['COMPLETE.json','REVIEW.json'])
        raw=(output/'REVIEW.json').read_text()
        for key in ['PRIVATE_VALUE_CANARY','body_base64','Bearer','set-cookie','api_key']:
            self.assertNotIn(key,raw)
        self.assertEqual(exported['review_sha256'],digest(jread(output/'REVIEW.json')))
        self.assertEqual(jread(output/'COMPLETE.json')['review_sha256'],exported['review_sha256'])
        for p in output.iterdir():self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o600)
        # An inherited directory setgid bit is not an extra access permission.
        # Preserve it; assert user-only access bits without chmod or policy changes.
        self.assertEqual(stat.S_IMODE(output.stat().st_mode) & 0o777,0o700)
        self.assertFalse(stat.S_IMODE(output.stat().st_mode) & 0o4000)
        with self.assertRaises(FileExistsError):engine.export_review(r['path'],r['done']['manifest_sha256'],output)
        self.assertEqual(before,{p.name:sha(p.read_bytes()) for p in r['path'].iterdir() if p.is_file()})
        for p in output.iterdir():(r['transcript']/('EXPORTED_'+p.name)).write_bytes(p.read_bytes())

    def test_P03_captured_synthetic_headers_never_enter_public_or_diagnostic_output(self):
        from efs_bridge import fixtures
        from bounded_diagnostics import from_offline_run
        from launcher import engine
        from launcher.storage import canonical
        s=fixtures.fixture('invocation_RAW')[0]['scenario'];replies=responses(s)
        value=json.loads(replies[0]['body']);value['store']=True;replies[0]['body']=canonical(value)
        r=execute_case('synthetic_private_header_canary',s,replies=replies,header_canary=True,
                       expected={'mismatch':'store','header_values_withheld':True})
        captures=[base64.b64decode(e['data']['worker_record']['wire_capture']['raw_base64'])
                  for e in r['events'] if e['kind']=='HTTP']
        self.assertTrue(any(b'PRIVATE_HEADER_CANARY_ID' in c and b'PRIVATE_HEADER_CANARY_COOKIE' in c for c in captures))
        report=engine.public_report(r['inspection'])
        diag=from_offline_run(r['path'],r['done']['manifest_sha256'])
        self.assertNotIn('PRIVATE_HEADER_CANARY',json.dumps(report));self.assertNotIn('PRIVATE_HEADER_CANARY',json.dumps(diag))
        self.assertEqual(diag['rows'][0]['setting'],'store')
        save(r['transcript']/'BOUNDED_DIAGNOSTIC.json',diag)

    def test_P03_public_export_path_escape_symlink_and_wrong_pin_rejected(self):
        from launcher import engine
        r=self.mismatch('export_boundaries')
        with self.assertRaises(ValueError):engine.export_review(r['path'],r['done']['manifest_sha256'],OUT/'outside-package')
        link=unique('export-link');target=unique('export-target');target.mkdir();link.symlink_to(target,target_is_directory=True)
        try:
            with self.assertRaises((ValueError,FileExistsError)):
                engine.export_review(r['path'],r['done']['manifest_sha256'],link)
            self.assertEqual(list(target.iterdir()),[])
        finally:link.unlink()
        p=unique('wrong-export-pin')
        with self.assertRaises(ValueError):engine.export_review(r['path'],'0'*64,p)
        self.assertFalse(p.exists())

class PackagingTests(unittest.TestCase):
    def test_P04_clean_archive_extraction_matches_checkpoint_and_lock(self):
        archive=DELIVERY/'preserved/OFFLINE_CHECKPOINT.zip'
        self.assertEqual(sha(archive.read_bytes()),'1169d3e35af15d34f2420bf60e3d7f567ec1e1c08662f08a7c546b509c6463e8')
        dest=OUT/'clean-extraction';dest.mkdir()
        with zipfile.ZipFile(archive) as z:
            names=z.namelist();self.assertEqual(len(names),len(set(names)));self.assertIsNone(z.testzip())
            for info in z.infolist():
                rel=PurePosixPath(info.filename)
                self.assertFalse(rel.is_absolute());self.assertNotIn('..',rel.parts)
                self.assertFalse(stat.S_ISLNK(info.external_attr>>16))
                if info.is_dir():continue
                target=dest/rel;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(z.read(info))
        candidate=dest/'candidate';lock=jread(candidate/'SOURCE_LOCK.json')
        self.assertEqual(len(lock['files']),289)
        from launcher.storage import digest
        self.assertEqual(digest(lock['files']),lock['source_inventory_sha256'])
        self.assertEqual(lock['source_inventory_sha256'],'6ac466795672ffad146488270028edb08f2fd80506197c990ccf711949e692fc')
        for name,entry in lock['files'].items():
            raw=(candidate/name).read_bytes();self.assertEqual({'bytes':len(raw),'sha256':sha(raw)},entry,name)
        inventory={p.relative_to(candidate).as_posix():{'bytes':p.stat().st_size,'sha256':sha(p.read_bytes())} for p in candidate.rglob('*') if p.is_file()}
        self.assertEqual(len(inventory),1653)
        self.assertEqual(digest(inventory),'af4a587bfb56f50d0bde1fdfc6be26a8c9784d91f0e88a8573aa8067b346236c')
        save(OUT/'CLEAN_EXTRACTION.json',{'archive_sha256':sha(archive.read_bytes()),'full_snapshot_sha256':digest(inventory),
            'files':1653,'locked_source_files':289,'production_entrypoints_executed':False})

    def test_P04_clean_copy_rejects_live_commands_before_state_access(self):
        # This is a new clean-layout boundary check, not production execution.
        # The preserved entrypoint rejects each token before imports/state access.
        observations=[]
        for operation in ('prepare','readiness','authorize','launch','status'):
            proc=subprocess.run([sys.executable,'-I','-B',str(ROOT/'run_launcher.py'),operation],
                                env={'HOME':str(OUT/'synthetic-cli-home'),'PATH':'/usr/bin:/bin'},
                                capture_output=True,text=True,timeout=5)
            self.assertNotEqual(proc.returncode,0)
            value=json.loads(proc.stderr);self.assertEqual(value['code'],'V004_OFFLINE_DEVELOPMENT_ONLY')
            self.assertFalse(value['live_authorization_created_by_error_handler'])
            observations.append({'argument':operation,'returncode':proc.returncode,'receipt':value})
        self.assertFalse((OUT/'synthetic-cli-home').exists())
        save(OUT/'OFFLINE_ENTRYPOINT_NEGATIVES.json',observations)
