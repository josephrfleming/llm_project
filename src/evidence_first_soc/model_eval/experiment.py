"""Offline planner and mock-only custody adapter. No network transport exists."""
import json
from pathlib import Path
from hashlib import sha256
from typing import Literal
from pydantic import Field, model_validator
from evidence_first_soc.ir import Typed
from .contracts import ModelProfile, Proposal, TaskSpec, VERSION
from .packet import canonical, digest

DISCLOSURE = ('The evaluated model was accessed through hosted inference. '
    'It was selected as a proxy for a model class that could plausibly '
    'be deployed locally. The experiment evaluates model capability '
    'under the specified evidence representation, not actual local '
    'hardware performance, privacy, latency, throughput, or energy use.')
ARMS=('DETERMINISTIC_BASELINE','LOCAL_CLASS_STRUCTURED','LOCAL_CLASS_RAW','FRONTIER_STRUCTURED','HIERARCHICAL_ESCALATION')
Delivery=Literal['VALID','SCHEMA_INVALID','REFUSAL','TRUNCATED','TIMEOUT','PROVIDER_ERROR','OTHER_TECHNICAL_FAILURE']

class Manifest(Typed):
    version: Literal['phase4/1.0'] = VERSION
    phase: Literal['4A'] = '4A'
    cases: tuple[str, ...] = Field(min_length=1)
    arms: tuple[Literal['DETERMINISTIC_BASELINE','LOCAL_CLASS_STRUCTURED','LOCAL_CLASS_RAW','FRONTIER_STRUCTURED','HIERARCHICAL_ESCALATION'], ...]
    profile: ModelProfile
    responses_per_case: Literal[1] = 1
    attempt_ceiling: int = Field(ge=0, le=24)
    input_token_ceiling: int = Field(gt=0)
    input_dollars_per_million: float = Field(ge=0,allow_inf_nan=False)
    output_dollars_per_million: float = Field(ge=0,allow_inf_nan=False)
    dollar_ceiling: float = Field(ge=0,allow_inf_nan=False)
    experimental_provider_calls: Literal[0] = 0
    target_model_calls: Literal[0] = 0
    @model_validator(mode='after')
    def unique(self):
        if len(set(self.cases))!=len(self.cases) or len(set(self.arms))!=len(self.arms):
            raise ValueError('duplicate cases/arms')
        return self


def plan(m):
    if any(a in m.arms for a in ('FRONTIER_STRUCTURED','HIERARCHICAL_ESCALATION')):
        raise ValueError('future comparison needs separate multi-profile design; not budgetable in first pilot')
    if any(a.startswith('LOCAL_CLASS') for a in m.arms) and m.profile.deployment_class!='LOCAL_CLASS':
        raise ValueError('local-class arms require local-class profile')
    count=len(m.cases)*sum(a!='DETERMINISTIC_BASELINE' for a in m.arms)
    if count>m.attempt_ceiling: raise ValueError('attempt ceiling exceeded')
    if m.input_token_ceiling+m.profile.max_output_tokens>m.profile.context_window: raise ValueError('context budget exceeded')
    cost=m.attempt_ceiling*(m.input_token_ceiling*m.input_dollars_per_million+m.profile.max_output_tokens*m.output_dollars_per_million)/1_000_000
    if cost>m.dollar_ceiling: raise ValueError('dollar ceiling exceeded')
    return dict(manifest_sha256=digest(m),cases=len(m.cases),arms=m.arms,planned_attempts=count,
        attempt_ceiling=m.attempt_ceiling,max_token_exposure=m.attempt_ceiling*(m.input_token_ceiling+m.profile.max_output_tokens),
        estimated_maximum_cost=cost,rate_basis='planning assumptions, not a provider quote',
        experimental_provider_calls=0,target_model_calls=0,disclosure=DISCLOSURE)


def serialize_request(p, task, profile):
    if profile.request_timestamp is not None or profile.response_timestamp is not None:
        raise ValueError('timestamps belong in attempt custody, not frozen request profile')
    return canonical(dict(case_packet=p.model_dump(mode='json') if hasattr(p,'model_dump') else p,
        task=task.model_dump(mode='json'), model_profile=profile.model_dump(mode='json'),
        output_schema=Proposal.model_json_schema(),output_schema_version=VERSION))

class MockAdapter:
    """Explicit canned byte response; cannot accept a callable/network transport."""
    def __init__(self, response: bytes, state: Delivery='VALID'):
        if type(response) is not bytes: raise TypeError('mock response must be bytes')
        self.response=response
        self.state=state
        self.calls=0
    def generate(self, case_packet, task_spec, model_profile):
        self.calls+=1
        return self.response,self.state

class AttemptRecord(Typed):
    attempt_id: int = Field(ge=1)
    request_sha256: str
    response_sha256: str
    provider: str
    model: str
    configuration: ModelProfile
    case_snapshot: str
    task_version: str
    output_schema_version: str
    request_timestamp: str
    response_timestamp: str
    usage_metadata: dict
    delivery_state: Delivery
    mock: Literal[True] = True


def record_mock(root, p, profile, adapter, *, attempt_ceiling=1):
    """Test-only run directory, append-only attempts, never retry a failed attempt."""
    from datetime import datetime, timezone
    if type(adapter) is not MockAdapter: raise PermissionError('only concrete mock adapter allowed in Phase 4A')
    root=Path(root); root.mkdir(parents=True,exist_ok=True)
    existing=sorted(root.glob('attempt-*'))
    number=len(existing)+1
    if number>attempt_ceiling: raise ValueError('attempt ceiling exceeded')
    path=root/f'attempt-{number:04d}'; path.mkdir()  # reserve before generation, crash is visible
    request=serialize_request(p,TaskSpec(),profile)
    (path/'request.bin').write_bytes(request)
    start=datetime.now(timezone.utc).isoformat()
    response,state=adapter.generate(p,TaskSpec(),profile)
    end=datetime.now(timezone.utc).isoformat()
    if state=='VALID':
        try: Proposal.model_validate_json(response)
        except ValueError: state='SCHEMA_INVALID'
    (path/'response.bin').write_bytes(response)
    record=AttemptRecord(attempt_id=number,request_sha256=sha256(request).hexdigest(),response_sha256=sha256(response).hexdigest(),
        provider=profile.provider,model=profile.provider_model_name,configuration=profile,case_snapshot=p.snapshot_id,
        task_version=VERSION,output_schema_version=VERSION,request_timestamp=start,response_timestamp=end,
        usage_metadata={'input_tokens':None,'output_tokens':None,'estimated_provider_cost':0,'calls':1,
            'latency_seconds':(datetime.fromisoformat(end)-datetime.fromisoformat(start)).total_seconds()},delivery_state=state)
    (path/'record.json').write_bytes(canonical(record))
    return record


def verify_run(root):
    root=Path(root)
    if not root.is_dir(): raise ValueError('run directory absent')
    paths=sorted(root.iterdir()); states={s:0 for s in Delivery.__args__}
    for number,path in enumerate(paths,1):
        if path.name!=f'attempt-{number:04d}' or not path.is_dir(): raise ValueError('attempt sequence/extra file mismatch')
        if {x.name for x in path.iterdir()}!={'request.bin','response.bin','record.json'}: raise ValueError('incomplete/extra custody files')
        r=AttemptRecord.model_validate_json((path/'record.json').read_bytes())
        req=(path/'request.bin').read_bytes(); resp=(path/'response.bin').read_bytes(); body=json.loads(req)
        if r.attempt_id!=number or sha256(req).hexdigest()!=r.request_sha256 or sha256(resp).hexdigest()!=r.response_sha256:
            raise ValueError('custody hash/sequence mismatch')
        if body['model_profile']!=r.configuration.model_dump(mode='json') or body['case_packet']['snapshot_id']!=r.case_snapshot:
            raise ValueError('custody metadata mismatch')
        if r.provider!=r.configuration.provider or r.model!=r.configuration.provider_model_name: raise ValueError('model label mismatch')
        if r.delivery_state=='VALID': Proposal.model_validate_json(resp)
        states[r.delivery_state]+=1
    return dict(attempts=len(paths),delivery_states=states,mock_only=True,experimental_provider_calls=0,disclosure=DISCLOSURE)
