"""Focused tests for the one-way null-output-schema compatibility allowance.

Sanitized-derivative replay is distinct from synthetic mutation tests. No test
calls the launcher or a provider; MockRuntime instances are in-memory only.
"""
import base64
from copy import deepcopy
import hashlib
import itertools
import json
from pathlib import Path
import unittest
from launcher import VENDOR
from efs_bridge import wire
from efs_bridge.storage import canonical

FIXTURE=Path(__file__).resolve().parent/'fixtures/tools_echo'
SENT=json.loads((FIXTURE/'request.json').read_bytes())
RESPONSE=json.loads((FIXTURE/'response.json').read_bytes())
EXPECTED_USAGE=json.loads((FIXTURE/'usage_expected.json').read_bytes())
from efs_bridge.accounting import default_policy
from launcher.engine import make_interface
from launcher.protocol import cells
INTERFACE=make_interface(cells()[0]['scenario'])
PREPARED=wire.prepare(INTERFACE,wire.initial_history(INTERFACE),'sanitized-offline-replay')
assert wire.request_value(PREPARED)==SENT
EXCHANGE=wire.retain_exchange(wire.http_fixture(canonical(RESPONSE)))
POLICY=default_policy()

class ToolsEchoNullTests(unittest.TestCase):
    def setUp(self):
        self.response=deepcopy(RESPONSE)
        self.prepared=deepcopy(PREPARED)

    def classify(self, value=None, prepared=None):
        raw=canonical(self.response if value is None else value)
        retained=wire.retain_exchange(wire.http_fixture(raw))
        return wire.classify(retained,POLICY,self.prepared if prepared is None else prepared)

    def assert_mismatch(self, value=None, reason='tools', prepared=None):
        mapping,_=self.classify(value,prepared)
        self.assertEqual(mapping['kind'],'RETURNED_SETTINGS_MISMATCH')
        self.assertEqual(mapping['reason'],reason)
        self.assertEqual(mapping['call_indices'],[])
        self.assertIsNone(mapping['final_index'])

    def prepared_with_tools(self, tools):
        sent=deepcopy(SENT);sent['tools']=tools
        raw=canonical(sent);p=deepcopy(PREPARED)
        p.update(body_base64=base64.b64encode(raw).decode(),body_bytes=len(raw),
                 body_sha256=hashlib.sha256(raw).hexdigest())
        return p

    def test_sanitized_exchange_clears_all_later_mapper_checks(self):
        mapping,value=wire.classify(EXCHANGE,POLICY,PREPARED)
        self.assertEqual(mapping['kind'],'TOOLS')
        self.assertEqual(mapping['call_indices'],[0])
        self.assertEqual(value,RESPONSE)
        call=wire.call_at(value,0)
        self.assertEqual(call['name'],'read_case')
        self.assertEqual(call['arguments'],'{"case_id":"current"}')

    def test_exact_requested_tool_echo_still_accepted(self):
        self.response['tools']=deepcopy(SENT['tools'])
        self.assertEqual(self.classify()[0]['kind'],'TOOLS')

    def test_all_eight_subsets_of_added_null_fields_accepted(self):
        for mask in range(8):
            with self.subTest(mask=mask):
                response=deepcopy(RESPONSE);response['tools']=deepcopy(SENT['tools'])
                for i,tool in enumerate(response['tools']):
                    if mask & (1<<i):tool['output_schema']=None
                self.assertEqual(self.classify(response)[0]['kind'],'TOOLS')

    def test_nonnull_output_schema_rejected_on_each_tool(self):
        for i,value in itertools.product(range(3),[{}, {'type':'string'},False,0,'',[], 'null']):
            with self.subTest(tool=i,value=value):
                response=deepcopy(RESPONSE);response['tools'][i]['output_schema']=value
                self.assert_mismatch(response)

    def test_unknown_added_field_not_ignored_even_if_null(self):
        for i,value in itertools.product(range(3),[None,False,0,{},'x']):
            with self.subTest(tool=i,value=value):
                response=deepcopy(RESPONSE);response['tools'][i]['unexpected_field']=value
                self.assert_mismatch(response)

    def test_each_existing_tool_field_deletion_rejected(self):
        for i,tool in enumerate(SENT['tools']):
            for field in tool:
                with self.subTest(tool=i,field=field):
                    response=deepcopy(RESPONSE);del response['tools'][i][field]
                    self.assert_mismatch(response)

    def test_name_description_type_and_strictness_changes_rejected(self):
        changes={'name':'different_tool','description':'changed','type':'custom','strict':True}
        for i,(field,value) in itertools.product(range(3),changes.items()):
            with self.subTest(tool=i,field=field):
                response=deepcopy(RESPONSE);response['tools'][i][field]=value
                self.assert_mismatch(response)

    def test_boolean_zero_is_not_false(self):
        for i in range(3):
            with self.subTest(tool=i):
                response=deepcopy(RESPONSE);response['tools'][i]['strict']=0
                self.assert_mismatch(response)

    def test_nested_input_schema_changes_rejected(self):
        for i in range(3):
            with self.subTest(tool=i):
                response=deepcopy(RESPONSE)
                response['tools'][i]['parameters']['properties']['case_id']['enum']=['another']
                self.assert_mismatch(response)

    def test_nested_null_fields_are_not_normalized(self):
        for i in range(3):
            with self.subTest(tool=i):
                response=deepcopy(RESPONSE);response['tools'][i]['parameters']['output_schema']=None
                self.assert_mismatch(response)

    def test_missing_added_duplicate_tools_rejected(self):
        mutations=[deepcopy(RESPONSE['tools'][:-1]),deepcopy(RESPONSE['tools'])+[deepcopy(RESPONSE['tools'][0])],
                   [deepcopy(RESPONSE['tools'][0])]*3]
        for tools in mutations:
            with self.subTest(tools=len(tools)):
                response=deepcopy(RESPONSE);response['tools']=tools;self.assert_mismatch(response)

    def test_reordered_tools_rejected(self):
        for order in itertools.permutations(range(3)):
            if order==(0,1,2):continue
            with self.subTest(order=order):
                response=deepcopy(RESPONSE);response['tools']=[deepcopy(RESPONSE['tools'][i]) for i in order]
                self.assert_mismatch(response)

    def test_malformed_tool_collections_rejected(self):
        for value in [None,{},'',False,0,[None]*3,[{},None,{}]]:
            with self.subTest(value=value):
                response=deepcopy(RESPONSE);response['tools']=value;self.assert_mismatch(response)

    def test_omitted_tools_retains_original_optional_echo_policy(self):
        # Explicitly characterize the inherited missing-echo allowance, not a new guarantee.
        del self.response['tools']
        self.assertEqual(self.classify()[0]['kind'],'TOOLS')

    def test_requested_explicit_null_is_not_equivalent_to_returned_omission(self):
        tools=deepcopy(SENT['tools']);tools[0]['output_schema']=None
        response=deepcopy(RESPONSE);del response['tools'][0]['output_schema']
        self.assert_mismatch(response,prepared=self.prepared_with_tools(tools))

    def test_requested_nonnull_schema_must_be_echoed_exactly(self):
        tools=deepcopy(SENT['tools']);tools[0]['output_schema']={'type':'object','additionalProperties':False}
        prepared=self.prepared_with_tools(tools)
        self.assert_mismatch(prepared=prepared)
        self.response['tools'][0]['output_schema']=deepcopy(tools[0]['output_schema'])
        self.assertEqual(self.classify(prepared=prepared)[0]['kind'],'TOOLS')
        self.response['tools'][0]['output_schema']['additionalProperties']=True
        self.assert_mismatch(prepared=prepared)

    def test_added_null_on_nonfunction_tool_not_allowed(self):
        requested=[{'type':'custom','name':'synthetic'}]
        returned=[{'type':'custom','name':'synthetic','output_schema':None}]
        self.assertFalse(wire._tools_echo_equal(returned,requested))
        self.assertTrue(wire._tools_echo_equal(requested,requested))

    def test_all_other_pinned_settings_still_rejected_when_changed(self):
        changes={'max_output_tokens':2049,'store':True,'stream':True,'background':True,
                 'parallel_tool_calls':True,'truncation':'auto','tool_choice':'none','instructions':'changed'}
        for field,value in changes.items():
            with self.subTest(field=field):
                response=deepcopy(RESPONSE);response[field]=value
                self.assert_mismatch(response,reason=field)

    def test_reasoning_effort_and_text_format_remain_checked(self):
        for outer,inner,value in [('reasoning','effort','low'),('text','format',{'type':'json_object'})]:
            with self.subTest(outer=outer):
                response=deepcopy(RESPONSE);response[outer][inner]=value
                self.assert_mismatch(response,reason=outer+'.'+inner)

    def test_model_and_service_tier_still_checked_before_tools(self):
        for key,value,kind in [('model','different','MODEL_MISMATCH'),('service_tier','priority','SERVICE_TIER_UNVERIFIED')]:
            with self.subTest(key=key):
                response=deepcopy(RESPONSE);response[key]=value
                self.assertEqual(self.classify(response)[0]['kind'],kind)

    def test_provider_noncompletion_and_error_still_rejected_after_tools(self):
        for key,value,kind in [('status','incomplete','PROVIDER_NOT_COMPLETED'),('error',{'code':'synthetic'},'INCONSISTENT_RESPONSE_STATUS'),('incomplete_details',{'reason':'synthetic'},'INCONSISTENT_RESPONSE_STATUS')]:
            with self.subTest(key=key):
                response=deepcopy(RESPONSE);response[key]=value
                self.assertEqual(self.classify(response)[0]['kind'],kind)

    def test_unknown_output_and_added_call_fields_still_rejected(self):
        response=deepcopy(RESPONSE);response['output'][0]['unknown']=None
        self.assertEqual(self.classify(response)[0]['kind'],'UNSUPPORTED_CALL_ENVELOPE')
        response=deepcopy(RESPONSE);response['output'][0]['type']='unknown'
        self.assertEqual(self.classify(response)[0]['kind'],'UNSUPPORTED_OUTPUT_TYPE')

    def test_duplicate_json_key_rejected_before_compatibility(self):
        raw=b'{"object":"response","object":"response"}'
        mapping,_=wire.classify(wire.retain_exchange(wire.http_fixture(raw)),POLICY,PREPARED)
        self.assertEqual(mapping['kind'],'MALFORMED_JSON')

    def test_original_objects_and_raw_bytes_unchanged(self):
        before=(canonical(EXCHANGE),canonical(PREPARED),canonical(RESPONSE))
        mapping,parsed=wire.classify(EXCHANGE,POLICY,PREPARED)
        self.assertEqual(before,(canonical(EXCHANGE),canonical(PREPARED),canonical(RESPONSE)))
        self.assertTrue(all(t['output_schema'] is None for t in parsed['tools']))
        self.assertEqual(base64.b64decode(EXCHANGE['body_base64']),canonical(RESPONSE))
        self.assertEqual(mapping['usage'],EXPECTED_USAGE)

    def test_helper_never_mutates_input_lists_or_nested_schemas(self):
        returned=deepcopy(RESPONSE['tools']);requested=deepcopy(SENT['tools'])
        before=(canonical(returned),canonical(requested))
        self.assertTrue(wire._tools_echo_equal(returned,requested))
        self.assertEqual(before,(canonical(returned),canonical(requested)))
        returned[1]['parameters']['properties']['finding']['additionalProperties']=True
        before=(canonical(returned),canonical(requested))
        self.assertFalse(wire._tools_echo_equal(returned,requested))
        self.assertEqual(before,(canonical(returned),canonical(requested)))

    def test_outbound_request_unchanged_and_no_output_schema_added(self):
        interface=INTERFACE
        generated=wire.prepare(interface,wire.initial_history(interface),PREPARED['client_request_id'])
        self.assertEqual(generated,PREPARED)
        self.assertTrue(all('output_schema' not in t for t in wire.request_value(generated)['tools']))
