"""Independent offline specifications. Never start a socket, sensor, or campaign action."""
import importlib.util
import json
from pathlib import Path
import pytest
from evidence_first_soc.campaign_preflight import protocol as p
from evidence_first_soc.zeek_detection.rules import frozen_hash
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'experiments/phase12a/labeled_campaign_preflight_v1'
def read(name):return json.loads((OUT/name).read_text())

def test_frozen_research_rules():
 assert frozen_hash()=='59b13387a0905518dea1af4a4aff9727ce3ddbea160299be6e91c142dba3395a'
 assert len(read('frozen_phase11f_ruleset.json')['rules'])==6

def test_canonical_serialization():
 assert p.canonical({'b':2,'a':1})==b'{"a":1,"b":2}'
 assert p.sha({'b':2,'a':1})==p.sha({'a':1,'b':2})
 with pytest.raises(ValueError):p.canonical({'x':float('nan')})

def test_order_is_frozen_and_input_independent():
 trials=read('trial_manifest.json')['primary_trials']
 assert p.order(trials)==read('randomized_trial_order.json')['order']
 assert p.order(list(reversed(trials)))==p.order(trials)
 assert p.order(trials,'other-seed')!=p.order(trials)
 with pytest.raises(ValueError):p.order(trials+trials[:1])

def test_counts_pairing_and_unique_identifiers():
 ts=read('trial_manifest.json')['primary_trials'];cs=read('trial_conditions.json')
 assert ts==p.trials(cs)
 assert len(ts)==50 and len({t['TRIAL_ID'] for t in ts})==50
 assert len({t['client_source_port'] for t in ts})==50
 assert len({t['replacement_source_port'] for t in ts})==50
 assert len({t['family'] for t in ts})==5
 for rule in ('601','602','603','604','606'):
  selected=[t for t in ts if t['rule_id'].endswith(rule)]
  assert sum(t['planned_label']=='POSITIVE' for t in selected)==5
  assert sum(t['planned_label']=='NEGATIVE' for t in selected)==5
  a,b=[c for c in cs if c['rule_id'].endswith(rule)]
  assert a['expected_result']!=b['expected_result']
  assert {k for k in a['action'] if a['action'][k]!=b['action'][k]}=={'principal_value'}
 assert not any(t['rule_id'].endswith('605') for t in ts)

@pytest.mark.parametrize('label,expected',[('POSITIVE','POSITIVE_CONDITION_PERFORMED'),('NEGATIVE','NEGATIVE_TWIN_PERFORMED')])
def test_independent_action_labels(label,expected):
 receipt=dict(exit_code=0,action_completed=True,journal_valid=True)
 assert p.action_label(label,receipt)==expected
 with pytest.raises(ValueError):p.action_label(label,dict(receipt,rule_match=True))
 assert p.action_label(label,dict(receipt,exit_code=1))=='ACTION_FAILED'
 assert p.action_label(label,dict(receipt,journal_valid=False))=='TRIAL_INVALID_OTHER'

def test_schema_excludes_detection_data():
 import jsonschema
 schema=read('ground_truth_schema.json');jsonschema.Draft202012Validator.check_schema(schema)
 entry={k:('0'*64 if 'sha256' in k or k=='protocol_hash' else '127.0.0.1' if k in ('owned_source','owned_destination') else 18080 if k=='destination_port' else 41001 if k=='client_source_port' else 1 if 'monotonic' in k else 'POSITIVE' if k=='planned_label' else 'POSITIVE_CONDITION_PERFORMED' if k=='action_label' else 'synthetic') for k in schema['required']}
 jsonschema.validate(entry,schema)
 with pytest.raises(jsonschema.ValidationError):jsonschema.validate(dict(entry,rule_result='MATCH'),schema)
 with pytest.raises(jsonschema.ValidationError):jsonschema.validate(dict(entry,action_label='SOURCE_VISIBILITY_FAILED'),schema)

@pytest.mark.parametrize('reason',['CLIENT_ACTION_FAILED','SERVER_UNAVAILABLE','JOURNAL_FAILURE'])
def test_replacement_identity(reason):
 t=read('trial_manifest.json')['primary_trials'][0]
 assert p.replacement_id(t['TRIAL_ID'],reason)==t['replacement_id']
 assert t['replacement_id']!=t['TRIAL_ID']
 with pytest.raises(ValueError):p.replacement_id(t['replacement_id'],reason)
 with pytest.raises(ValueError):p.replacement_id(t['TRIAL_ID'],reason,True)

@pytest.mark.parametrize('reason',['UNEXPECTED_MATCH','SOURCE_VISIBILITY_FAILED','EXPECTED_MATCH_NOT_OBSERVED','CUSTODY_FAILURE'])
def test_unfavorable_outcomes_cannot_authorize_replacement(reason):
 with pytest.raises(ValueError):p.replacement_id('12B-synthetic-01',reason)

def test_producibility_and_exclusion():
 rows=read('rule_campaign_eligibility.json')['rules'];p.validate_eligibility(rows)
 assert sum(r['CAMPAIGN_ELIGIBLE']=='YES' for r in rows)==4
 assert sum(r['CAMPAIGN_ELIGIBLE']=='CONDITIONAL' for r in rows)==1
 mime=next(r for r in rows if r['rule_id'].endswith('605'))
 assert mime['CAMPAIGN_ELIGIBLE']=='NO' and mime['SOURCE_PRODUCIBILITY']=='NOT_RELIABLY_PRODUCIBLE'
 with pytest.raises(ValueError):p.validate_eligibility([dict(mime,CAMPAIGN_ELIGIBLE='YES')])
 with pytest.raises(ValueError):p.validate_eligibility([dict(mime,SOURCE_PRODUCIBILITY='invented')])

@pytest.mark.parametrize('label,values,expected',[
 ('POSITIVE_CONDITION_PERFORMED',['MATCH'],'EXPECTED_MATCH_OBSERVED'),
 ('POSITIVE_CONDITION_PERFORMED',['MATCH','NO_MATCH'],'EXPECTED_MATCH_NOT_OBSERVED'),
 ('NEGATIVE_TWIN_PERFORMED',['NO_MATCH'],'EXPECTED_NONMATCH_CONFIRMED'),
 ('NEGATIVE_TWIN_PERFORMED',['NO_MATCH','MATCH'],'UNEXPECTED_MATCH'),
 ('NEGATIVE_TWIN_PERFORMED',['NOT_APPLICABLE'],'PIPELINE_EVALUATION_FAILED'),
 ('ACTION_FAILED',['MATCH'],'UNEVALUABLE_INVALID_ACTION')])
def test_all_observation_concordance(label,values,expected):
 assert p.classify({'action_label':label},dict(source_present=True,custody_valid=True,unambiguous=True,required_source_fields_present=True,predicate_results=values))['outcome']==expected

def test_missing_source_does_not_rewrite_ground_truth():
 truth={'action_label':'POSITIVE_CONDITION_PERFORMED'}
 result=p.classify(truth,{'source_present':False})
 assert result['diagnostic']=='SOURCE_VISIBILITY_FAILED' and not result['evaluable']
 assert truth['action_label']=='POSITIVE_CONDITION_PERFORMED'
 with pytest.raises(ValueError):p.classify({'action_label':'invented'}, {})

def test_protocol_freeze():
 assert p.verify_freeze(ROOT)==read('campaign_integrity_manifest.json')['CAMPAIGN_PROTOCOL_HASH']
 assert p.verify_freeze(ROOT)==p.verify_freeze(ROOT)

def test_offline_dns_wire_contract():
 spec=importlib.util.spec_from_file_location('offline_lab_io',OUT/'assets/lab_io.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 # Import creates no socket. Wire expectations independently specified.
 q=m.question('phase11f-rule-test.example.invalid',12001)
 assert q[:12]==bytes.fromhex('2ee100000001000000000000')
 assert q[-4:]==bytes.fromhex('00100001')
 assert m.response(q)[:12]==bytes.fromhex('2ee184000001000100000000')
 assert m.response(q)[-3:]==b'\x02ok'
 with pytest.raises(ValueError):m.question('unapproved.invalid',1)
 with pytest.raises(ValueError):m.response(b'bad')


def test_evaluable_denominator_independent_of_detector_result():
 evidence=dict(source_present=True,custody_valid=True,unambiguous=True,required_source_fields_present=True)
 for results in ([],['MATCH'],['NO_MATCH'],['NOT_APPLICABLE'],['MALFORMED_RULE']):
  assert p.classify({'action_label':'POSITIVE_CONDITION_PERFORMED'},dict(evidence,predicate_results=results))['evaluable']
 missing=p.classify({'action_label':'POSITIVE_CONDITION_PERFORMED'},dict(evidence,required_source_fields_present=False,predicate_results=['MATCH']))
 assert not missing['evaluable']
