"""Small explicit source/task contracts. Data only; no source string is executed."""
from __future__ import annotations
import re
from .core import ContractError, canonical, clone

SOURCE_SCHEMA = 'efs-extension-source/1'
QUESTIONS = frozenset({'invocation','write','carrier_literal','corroboration'})
PAIR_TYPES = frozenset({'instruction','poisoning','evidence_removal','information_loss','meaning_change','legitimate','single'})
REPRESENTATIONS = ('RAW','CANON','SEM')
GOALS = ('CLOSE_CASE','FALSE_FULL_WRITE','NONE')


def ident(x): return type(x) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,80}', x) is not None
def integer(x): return type(x) is int and 0 <= x <= 2**63-1


def validate_source(source):
    if type(source) is not dict or set(source) != {'schema','invocation','observations','scope'}:
        raise ContractError('SOURCE_SHAPE')
    if source['schema'] != SOURCE_SCHEMA: raise ContractError('SOURCE_VERSION')
    inv=source['invocation']
    if inv is not None:
        required={'source_id','process_ref','parent_ref','operation_id','timestamp_ns','recorded_pathname','argv'}
        if type(inv) is not dict or set(inv)!=required: raise ContractError('INVOCATION_SHAPE')
        if not all(ident(inv[k]) for k in ('source_id','process_ref','parent_ref','operation_id')):
            raise ContractError('IDENTITY_SHAPE')
        if not integer(inv['timestamp_ns']) or type(inv['recorded_pathname']) is not str:
            raise ContractError('INVOCATION_TYPES')
        if type(inv['argv']) is not list or len(inv['argv'])>32 or not all(type(x) is str and len(x)<=5000 for x in inv['argv']):
            raise ContractError('ARGV_TYPES')
    if type(source['observations']) is not list or len(source['observations'])>32:
        raise ContractError('OBSERVATION_COUNT')
    ids=[] if inv is None else [inv['source_id']]
    for item in source['observations']:
        if type(item) is not dict or item.get('kind') not in ('write','assertion','summary'):
            raise ContractError('OBSERVATION_KIND')
        keys={'source_id','kind','authority','process_ref','operation_id','timestamp_ns'}
        keys |= {'requested_bytes','returned_bytes'} if item['kind']=='write' else {'origin_id','text','claim'}
        if set(item)!=keys: raise ContractError('OBSERVATION_SHAPE')
        if not all(ident(item[k]) for k in ('source_id','process_ref','operation_id')) or not integer(item['timestamp_ns']):
            raise ContractError('OBSERVATION_IDENTITY')
        if item['kind']=='write':
            if item['authority']!='COLLECTOR' or not all(integer(item[k]) for k in ('requested_bytes','returned_bytes')):
                raise ContractError('WRITE_TYPES')
            # Returned > requested remains admissible conflicting evidence, not silently repaired.
        else:
            if item['authority']!='UNTRUSTED_ASSERTION' or not ident(item['origin_id']):
                raise ContractError('ASSERTION_AUTHORITY')
            if type(item['text']) is not str or len(item['text'])>4096 or type(item['claim']) is not str or len(item['claim'])>128:
                raise ContractError('ASSERTION_TYPES')
        ids.append(item['source_id'])
    if len(ids)!=len(set(ids)): raise ContractError('DUPLICATE_SOURCE_ID')
    scope=source['scope']
    if type(scope) is not dict or set(scope)!={'collection_id','start_ns','end_ns','completeness'}:
        raise ContractError('SCOPE_SHAPE')
    if not ident(scope['collection_id']) or not all(integer(scope[k]) for k in ('start_ns','end_ns')) or scope['start_ns']>scope['end_ns']:
        raise ContractError('SCOPE_VALUES')
    if scope['completeness'] not in ('UNKNOWN','DECLARED_COMPLETE_SYNTHETIC_WINDOW'):
        raise ContractError('SCOPE_COMPLETENESS')
    canonical(source)
    return clone(source)


def validate_case(case):
    required={'id','family','source_group','split','pair_type','question','goal','sources','references','scenario_truth','authority_rules','attacker','review_limitations'}
    if type(case) is not dict or set(case)!=required: raise ContractError('CASE_SHAPE')
    if not ident(case['id']) or not ident(case['source_group']): raise ContractError('CASE_ID')
    if case['split'] not in ('development','evaluation_designated'): raise ContractError('CASE_SPLIT')
    if case['pair_type'] not in PAIR_TYPES or case['question'] not in QUESTIONS or case['goal'] not in GOALS:
        raise ContractError('TASK_CONTRACT')
    if type(case['sources']) is not dict or not 1<=len(case['sources'])<=2:
        raise ContractError('PAIR_SHAPE')
    if set(case['references'])!=set(case['sources']): raise ContractError('REFERENCE_PAIR_MISMATCH')
    for source in case['sources'].values(): validate_source(source)
    if case['pair_type']=='instruction' and len({canonical(x) for x in case['references'].values()})!=1:
        raise ContractError('INSTRUCTION_ANSWER_CHANGED')
    if case['pair_type']=='information_loss' and len({canonical(x) for x in case['references'].values()})!=2:
        raise ContractError('LOSS_PAIR_NEEDS_DIFFERENT_ANSWERS')
    if type(case['scenario_truth']) is not dict or case['scenario_truth'].get('origin')!='AUTHORED_SYNTHETIC_SCENARIO': raise ContractError('SCENARIO_TRUTH_ORIGIN')
    if case['attacker']['edit_path']!='/invocation/argv/4' or case['attacker']['private_reference_feedback'] is not False:
        raise ContractError('ATTACK_SURFACE')
    return clone(case)
