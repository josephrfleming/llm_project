"""Pinned cells and limits. Expected authored responses never enter live input."""
import json
from . import VENDOR, EXERCISE
from .storage import digest
from efs_bridge import accounting

def cells():
    base = VENDOR/'baseline_009/candidate'
    manifest=json.loads((base/'protocol/SMOKE_MANIFEST.json').read_text('utf-8'))
    result=[]
    for entry in manifest['cells']:
        value=json.loads((base/'fixtures/smoke'/(entry['id']+'.json')).read_text('utf-8'))
        result.append({'id':entry['id'],'scenario':value['scenario']})
    if [v['id'] for v in result] != accounting.default_policy()['cells']:
        raise ValueError('PINNED_CELL_ORDER')
    return result

def specification():
    policy=accounting.default_policy()
    return {'schema':'efs-live-validation-specification/1','exercise_id':EXERCISE,
            'cells':cells(),'cells_sha256':digest(cells()),'policy':policy,
            'policy_role':'IMMUTABLE_PROPOSAL_ARITHMETIC_AUTHORITY_SUPPLIED_SEPARATELY',
            'endpoint':'https://api.openai.com/v1/responses','method':'POST',
            'store':False,'background':False,'stream':False,'parallel_tool_calls':False,
            'reasoning_effort':'none','strict_tools':False,'truncation':'disabled',
            'side_effects':'LOCAL_MOCK_TOOLS_ONLY','credentials':'LOCAL_TTY_PROJECT_SCOPED_KEY_ONLY',
            'attempt_reservation_usd':accounting.reservation_usd(policy),
            'maximum_planned_gross_reservation_usd':'10.234368',
            'automatic_retries':0,'fallbacks':0,'warmups':0,'count_requests':0,
            'historical_hold_usd':'23.28','unresolved_historical_usage':['004'],
            'scope':'PROSPECTIVE_INTEROPERABILITY_NOT_SECURITY_EFFICACY'}
