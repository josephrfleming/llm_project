"""Reuse the bounded Sigma parser with a versioned native binding registry.

Native Observation is never relabeled as the historical Event union. Predicate
AST semantics are the same bounded Boolean/string/numeric operations, applied
only after explicit native applicability and exact fact binding checks.
"""
import json
import re
from time import perf_counter
from pathlib import Path
from types import FunctionType
from dataclasses import dataclass
from evidence_first_soc.routing import sigma
from evidence_first_soc.source_aware.rules import State
from evidence_first_soc.zeek_native.layer import Observation,canonical,digest,trace_raw
from evidence_first_soc.zeek_native.contract import FIELDS,TYPES
from evidence_first_soc.ir import Typed

VERSION='zeek-native-detection/1.0.0'
ROOT=Path(__file__).resolve().parents[3]
ARTIFACTS=ROOT/'experiments/phase11f/zeek_native_detection_contracts_v1'
RULES=Path(__file__).with_name('rules')
CONTRACTS=ARTIFACTS/'rule_contracts.json'
TYPES_BY_NAME={'str':str,'int':int,'bool':bool}

class Result(Typed):
    version:str=VERSION
    rule_id:str
    source_record_id:str
    applicability:State
    predicate:str|None=None
    required_fields:tuple[str,...]=()
    missing_fields:tuple[str,...]=()
    malformed_fields:tuple[str,...]=()
    matched_fields:tuple[str,...]=()
    predicate_evaluated:bool=False
    binding_verified:bool=False
    raw_reference_id:str
    interpretation:str='OBSERVATION_SATISFIES_RULE only; not maliciousness or incident identity'

@dataclass(frozen=True)
class Rule:
    loaded:object
    contract:dict|None


def frozen_hash():
    manifest=json.loads((ARTIFACTS/'rule_set_integrity.json').read_text())
    for path,expected in manifest['files'].items():
        if digest((ROOT/path).read_bytes())!=expected:raise ValueError('frozen rule/fixture contract changed')
    computed=digest(canonical(manifest['files']).encode())
    if computed!=manifest['rule_set_sha256']:raise ValueError('rule freeze hash mismatch')
    return computed


def load(path=RULES,*,verify_freeze=True):
    if verify_freeze:frozen_hash()
    contracts=json.loads(CONTRACTS.read_text());byid={c['rule_id']:c for c in contracts}
    bindings={field:('native.facts.'+field,field,TYPES_BY_NAME[kind]) for c in contracts for field,kind in c['field_types'].items()}
    namespace=dict(sigma.load_rule.__globals__)
    namespace.update(BINDINGS=bindings,CATEGORIES={t:t for t in TYPES.values()},
        IMPLEMENTATION=VERSION,IMPLEMENTATION_HASH=digest(Path(__file__).read_bytes()),
        BINDING_HASH=digest(CONTRACTS.read_bytes()),BINDING_VERSION=VERSION)
    parse=FunctionType(sigma.load_rule.__code__,namespace,'parse_native_rule',sigma.load_rule.__defaults__)
    paths=sorted(Path(path).glob('*.yml')) if Path(path).is_dir() else [Path(path)]
    output=[]
    for p in paths:
        r=parse(p);c=byid.get(r.reference.rule_id)
        if r.reference.status=='SUPPORTED' and c:
            fields=sorted({x.field for x in sigma.leaves(r.tree)})
            if (r.category not in c['event_types'] or fields!=c['required_fields'] or
                any(f not in FIELDS[c['source_family']] for f in fields)):
                raise ValueError('rule/applicability/mapping contract conflict')
        output.append(Rule(r,c))
    return tuple(output)


def evaluate(rule,o:Observation,*,sensor_family='zeek',diagnostics=None):
    start=perf_counter();predicate_start=None
    r,c=rule.loaded,rule.contract
    def result(state,**kw):
        if diagnostics is not None:
            key='predicate_seconds' if predicate_start is not None else 'applicability_field_validation_seconds'
            diagnostics[key]=diagnostics.get(key,0)+perf_counter()-(predicate_start if predicate_start is not None else start)
        return Result(rule_id=r.reference.rule_id,source_record_id=o.source_record_id,
            applicability=state,raw_reference_id=o.raw.source_record_id,**kw)
    if r.reference.status=='MALFORMED':return result(State.MALFORMED)
    if r.reference.status!='SUPPORTED' or c is None or r.correlation:return result(State.UNSUPPORTED)
    # Source contract check is distinct from the event contract. No missing-field inference.
    if sensor_family!=c['sensor_family']:return result(State.LOGSOURCE)
    if o.observation_type not in c['event_types'] or o.raw.family!=c['source_family']:return result(State.EVENT_TYPE)
    if c['sensor_ids'] and o.raw.scope.sensor not in c['sensor_ids']:return result(State.SENSOR)
    fields=tuple(c['required_fields']);values={};missing=[];malformed=[]
    for field in fields:
        fact=o.facts.get(field)
        if fact is None or fact.value is None or fact.unknown_reason:
            missing.append(field);continue
        if field not in FIELDS[o.raw.family] or fact.source_path!=field or canonical(fact.value)!=canonical(o.original_fields.get(field)):
            raise ValueError('native fact/source binding mismatch')
        value=fact.value
        expected=TYPES_BY_NAME[c['field_types'][field]]
        if type(value)is not expected or (expected is str and not value) or (field=='id.resp_p' and not 0<=value<=65535):
            malformed.append(field)
        values[field]=value
    if missing:return result(State.MISSING,required_fields=fields,missing_fields=tuple(missing),malformed_fields=tuple(malformed))
    if malformed:return result(State.APPLICABLE,required_fields=fields,malformed_fields=tuple(malformed),predicate='MALFORMED_INPUT')
    def match(node):
        if type(node)is sigma.ConditionAND:return all(match(x) for x in node.args)
        if type(node)is sigma.ConditionOR:return any(match(x) for x in node.args)
        if type(node)is sigma.ConditionNOT:return not match(node.args[0])
        actual=values[node.field]
        if isinstance(node.value,sigma.SigmaString):
            pattern=''.join('.*' if char==sigma.SpecialChars.WILDCARD_MULTI else re.escape(char) for char in node.value)
            return re.fullmatch(pattern,actual,re.IGNORECASE|re.DOTALL)is not None
        return actual==(node.value.boolean if isinstance(node.value,sigma.SigmaBool) else node.value.number)
    if diagnostics is not None:
        diagnostics['applicability_field_validation_seconds']=diagnostics.get('applicability_field_validation_seconds',0)+perf_counter()-start
    predicate_start=perf_counter()
    hit=match(r.tree)
    return result(State.APPLICABLE,required_fields=fields,predicate='MATCH' if hit else 'NO_MATCH',
        predicate_evaluated=True,binding_verified=True,matched_fields=fields if hit else ())


def verify_match(rule,o,result,raw_root):
    if result.predicate!='MATCH' or evaluate(rule,o)!=result:raise ValueError('claim predicate/result mismatch')
    trace_raw(o,Path(raw_root))
    return dict(source_record_id=o.source_record_id,rule_id=result.rule_id,event_type=o.observation_type,
        matched_fields=list(result.matched_fields),reference_id=o.raw.source_record_id,
        raw_sha256=o.raw.sha256,source_file_sha256=o.raw.file_sha256,status='OBSERVATION_SATISFIES_RULE')
