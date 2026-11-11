"""Detector-independent action labels and frozen, offline trial analysis."""
import hashlib
import json
from pathlib import Path

VERSION='controlled-campaign-protocol/1.0.0'
SEED='phase12a-20260914-v1'
RULE_HASH='59b13387a0905518dea1af4a4aff9727ce3ddbea160299be6e91c142dba3395a'
PRODUCIBILITY={'CONFIRMED_BY_SENSOR_CONTRACT','PLAUSIBLE_REQUIRES_PHASE12B_SMOKE_TRIAL','NOT_RELIABLY_PRODUCIBLE','UNSUPPORTED_CURRENT_LAB'}


def canonical(obj):return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def sha(obj):return hashlib.sha256(canonical(obj)).hexdigest()

def order(trials,seed=SEED):
    ids=[t['TRIAL_ID'] for t in trials]
    if len(ids)!=len(set(ids)):raise ValueError('duplicate trial IDs')
    return sorted(ids,key=lambda i:(hashlib.sha256((seed+'\0'+i).encode()).hexdigest(),i))

def validate_eligibility(rows):
    for r in rows:
        if r['SOURCE_PRODUCIBILITY'] not in PRODUCIBILITY:raise ValueError('unknown source state')
        if r['CAMPAIGN_ELIGIBLE'] not in ('YES','NO','CONDITIONAL'):raise ValueError('unknown eligibility')
        if r['SOURCE_PRODUCIBILITY'] in ('NOT_RELIABLY_PRODUCIBLE','UNSUPPORTED_CURRENT_LAB') and r['CAMPAIGN_ELIGIBLE']!='NO':raise ValueError('ineligible source admitted')
    return rows


def trials(conditions):
    out=[]
    for c in sorted(conditions,key=lambda c:c['CONDITION_ID']):
        if c['CAMPAIGN_ELIGIBLE']=='NO':continue
        for n in range(1,6):
            tid='12B-'+c['CONDITION_ID']+'-'+str(n).zfill(2)
            out.append(dict(TRIAL_ID=tid,CONDITION_ID=c['CONDITION_ID'],rule_id=c['rule_id'],family=c['family'],
                planned_label=c['planned_label'],expected_result=c['expected_result'],repetition=n,
                destination=c['destination'],action=c['action']))
    for n,t in enumerate(out,1):
        t.update(client_source_port=41000+n,replacement_id=t['TRIAL_ID']+'-R1',replacement_source_port=42000+n)
    return out


def action_label(planned_label,receipt):
    # Only the researcher/client action receipt is an input, never sensor/rule output.
    if set(receipt)-{'exit_code','action_completed','journal_valid'}:raise ValueError('non-action input to ground truth')
    if not receipt.get('journal_valid'):return 'TRIAL_INVALID_OTHER'
    if receipt.get('exit_code')!=0 or not receipt.get('action_completed'):return 'ACTION_FAILED'
    if planned_label=='POSITIVE':return 'POSITIVE_CONDITION_PERFORMED'
    if planned_label=='NEGATIVE':return 'NEGATIVE_TWIN_PERFORMED'
    raise ValueError('invalid planned label')


def replacement_id(original,reason,already_replaced=False):
    if already_replaced or original.endswith('-R1'):raise ValueError('replacement cap')
    if reason not in ('CLIENT_ACTION_FAILED','SERVER_UNAVAILABLE','JOURNAL_FAILURE'):raise ValueError('replacement not authorized for this reason')
    return original+'-R1'


def classify(truth,evidence):
    if truth['action_label'] not in ('POSITIVE_CONDITION_PERFORMED','NEGATIVE_TWIN_PERFORMED','ACTION_FAILED','TRIAL_INVALID_OTHER'):
        raise ValueError('invalid independent action label')
    if truth['action_label'] in ('ACTION_FAILED','TRIAL_INVALID_OTHER'):
        return dict(outcome='UNEVALUABLE_INVALID_ACTION',evaluable=False,concordant=False)
    if not evidence['source_present']:
        return dict(outcome='UNEVALUABLE_SOURCE_NOT_OBSERVED',diagnostic='SOURCE_VISIBILITY_FAILED',evaluable=False,concordant=False)
    if not evidence['custody_valid'] or not evidence['unambiguous']:
        return dict(outcome='UNEVALUABLE_BINDING',evaluable=False,concordant=False)
    if not evidence['required_source_fields_present']:
        return dict(outcome='UNEVALUABLE_REQUIRED_SOURCE_EVIDENCE',evaluable=False,concordant=False)
    values=evidence['predicate_results']
    if not values or any(v not in ('MATCH','NO_MATCH') for v in values):
        return dict(outcome='PIPELINE_EVALUATION_FAILED',evaluable=True,concordant=False)
    expected='MATCH' if truth['action_label']=='POSITIVE_CONDITION_PERFORMED' else 'NO_MATCH'
    # ALL primary observations must agree. Do not select a favorable transaction.
    concordant=all(v==expected for v in values)
    outcome=('EXPECTED_MATCH_OBSERVED' if concordant else 'EXPECTED_MATCH_NOT_OBSERVED') if expected=='MATCH' else ('EXPECTED_NONMATCH_CONFIRMED' if concordant else 'UNEXPECTED_MATCH')
    return dict(outcome=outcome,evaluable=True,concordant=concordant)


def verify_freeze(root):
    root=Path(root);m=json.loads((root/'experiments/phase12a/labeled_campaign_preflight_v1/campaign_integrity_manifest.json').read_text())
    for path,h in m['files'].items():
        if hashlib.sha256((root/path).read_bytes()).hexdigest()!=h:raise ValueError('protocol artifact changed')
    if sha(m['files'])!=m['CAMPAIGN_PROTOCOL_HASH']:raise ValueError('protocol hash mismatch')
    return m['CAMPAIGN_PROTOCOL_HASH']
