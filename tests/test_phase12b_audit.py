"""Offline synthetic campaign audit tests. No sockets, captures, services or traffic."""
import json
from pathlib import Path
import pytest
from evidence_first_soc.campaign_execution.audit import *
from evidence_first_soc.campaign_preflight.protocol import action_label,replacement_id
from evidence_first_soc.zeek_native.layer import Scope,read_records,digest
from evidence_first_soc.zeek_detection.executor import DetectionExecutor
ROOT=Path(__file__).resolve().parents[1]

def synthetic(tmp_path):
    p=tmp_path/'conn.log'
    records=[{'ts':ts,'uid':'synthetic-'+str(i),'id.orig_h':'127.0.0.1','id.orig_p':43001,
              'id.resp_h':'127.0.0.1','id.resp_p':65001 if i%2 else 65002,'proto':'tcp'}
             for i,ts in enumerate([97,98,100,112,113,200])]
    p.write_text(''.join(json.dumps(r)+'\n' for r in records))
    return p,list(read_records(p,Scope(sensor='synthetic',capture='synthetic-session')))

def trial():return dict(start_epoch=100,end_epoch=100,capture_session_id='synthetic-session',family='conn',
                        owned_source='127.0.0.1',owned_destination='127.0.0.1',client_source_port=43001)

def test_required_frozen_hashes_and_order():
    result=verify_protocol(ROOT)
    assert result['status']=='PASS' and result['required_hashes']==EXPECTED

@pytest.mark.parametrize('missing',RULES)
def test_every_source_gate_required(missing):
    gates={r:'PASS' for r in RULES};assert all_five_gates(gates)
    gates[missing]='FAIL_SENSOR_ERROR';assert not all_five_gates(gates)
    gates.pop(missing);assert not all_five_gates(gates)

def test_excluded_and_conditional_rules():
    gates={r:'PASS' for r in RULES};gates['605']='PASS';assert not all_five_gates(gates)
    gates.pop('605');gates['606']='CONDITIONAL';assert not all_five_gates(gates)
    gates['606']='PASS';assert all_five_gates(gates)

def test_action_labels_never_use_detector_result():
    receipt=dict(exit_code=0,action_completed=True,journal_valid=True)
    assert action_label('POSITIVE',receipt)=='POSITIVE_CONDITION_PERFORMED'
    with pytest.raises(ValueError):action_label('POSITIVE',dict(receipt,detector_outcome='MATCH'))

def test_frozen_window_inclusive_and_predicate_independent(tmp_path):
    _,obs=synthetic(tmp_path)
    selected=attribute(trial(),obs)
    assert sorted(Decimal(o.timestamp_numeric) for o in selected)==[98,100,112]
    assert len({o.original_fields['id.resp_p'] for o in selected})==2
    assert attribute(dict(trial(),client_source_port=43002),obs)==[]
    assert attribute(dict(trial(),capture_session_id='other'),obs)==[]
    with pytest.raises(ValueError):attribute(dict(trial(),end_epoch=99),obs)

def test_invalid_original_and_replacement_preserved():
    evidence=dict(source_present=True,custody_valid=True,unambiguous=True,required_source_fields_present=True,predicate_results=['MATCH'])
    original=dict(TRIAL_ID='synthetic-01',truth={'action_label':'ACTION_FAILED'},evidence={})
    replacement=dict(TRIAL_ID=replacement_id(original['TRIAL_ID'],'CLIENT_ACTION_FAILED'),truth={'action_label':'POSITIVE_CONDITION_PERFORMED'},evidence=evidence)
    result=concordance([original,replacement])
    assert len(result['trials'])==2 and result['evaluable']==1 and result['concordant']==1
    assert result['trials'][0]['outcome']=='UNEVALUABLE_INVALID_ACTION'
    with pytest.raises(ValueError):replacement_id(replacement['TRIAL_ID'],'CLIENT_ACTION_FAILED')
    with pytest.raises(ValueError):replacement_id(original['TRIAL_ID'],'EXPECTED_MATCH_NOT_OBSERVED')
    with pytest.raises(ValueError):concordance([original,original])

@pytest.mark.parametrize('predicate',['NOT_APPLICABLE','MALFORMED_RULE',None])
def test_detector_failure_not_excluded_when_raw_evidence_sufficient(predicate):
    result=concordance([dict(TRIAL_ID='synthetic',truth={'action_label':'POSITIVE_CONDITION_PERFORMED'},
        evidence=dict(source_present=True,custody_valid=True,unambiguous=True,required_source_fields_present=True,predicate_results=[predicate]))])
    assert result['evaluable']==1 and result['concordant']==0 and result['fraction']==0

def test_concordance_exact_counts():
    rows=[]
    for i,(label,values) in enumerate([('POSITIVE_CONDITION_PERFORMED',['MATCH']),('NEGATIVE_TWIN_PERFORMED',['NO_MATCH']),('NEGATIVE_TWIN_PERFORMED',['MATCH'])]):
        rows.append(dict(TRIAL_ID=str(i),truth={'action_label':label},evidence=dict(source_present=True,custody_valid=True,unambiguous=True,required_source_fields_present=True,predicate_results=values)))
    assert concordance(rows)['concordant']==2 and concordance(rows)['evaluable']==3
    assert concordance([])['fraction'] is None

def test_source_absence_not_a_nonmatch():
    result=concordance([dict(TRIAL_ID='absent',truth={'action_label':'NEGATIVE_TWIN_PERFORMED'},evidence={'source_present':False})])
    assert result['evaluable']==0 and result['trials'][0]['outcome']=='UNEVALUABLE_SOURCE_NOT_OBSERVED'

def test_authoritative_byte_traceability(tmp_path):
    p,obs=synthetic(tmp_path);selected=attribute(trial(),obs)
    result=trace_bindings(selected,tmp_path)
    assert len(result)==3 and all(r['file_sha256']==digest(p.read_bytes()) for r in result)
    p.write_text('{}\n')
    with pytest.raises(ValueError):trace_bindings(selected,tmp_path)

def test_synthetic_bounded_rule_partition_invariance(tmp_path):
    p,obs=synthetic(tmp_path);hashes=[]
    # Small synthetic chunks actually cross physical boundaries; not a primary replay claim.
    for i,(chunk,rows) in enumerate([(1,obs),(2,obs),(3,list(reversed(obs))),(4,obs[::2]+obs[1::2])]):
        e=DetectionExecutor(tmp_path/f'state-{i}.sqlite',sources={'conn.log':digest(p.read_bytes())})
        try:
            e.ingest(rows,chunk);h=e.execute()
            assert e.db.execute("SELECT count(*) FROM native_results WHERE predicate='MATCH'").fetchone()[0]==3
            hashes.append(h)
        finally:e.close()
    assert all(h==hashes[0] for h in hashes)
