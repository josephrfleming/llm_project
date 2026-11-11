"""Simulation-only executor trust boundary. No OS action adapters or dispatcher."""
from datetime import datetime
import json
from pathlib import Path
import re
from typing import Literal, Protocol

from pydantic import AwareDatetime, Field, StrictBool, model_validator
from evidence_first_soc.ir import Typed
from evidence_first_soc.storage import Store
from evidence_first_soc.endpoint_v1.adapter import Scope, identity, strict_object
from evidence_first_soc.endpoint_v1.handoff import local_file
from evidence_first_soc.endpoint_v1.routing import PROFILE
from . import authorization as auth
from . import response as response_module

LIMITATIONS = [
    'REQUIRE_REVIEW != AUTHORIZED; AUTHORIZED_FOR_REVIEW != AUTHORIZED_FOR_ACTION.',
    'AUTHORIZED_FOR_SIMULATION != AUTHORIZED_FOR_ENFORCEMENT.',
    'AUTHORIZED_FOR_ENFORCEMENT != EXECUTED; SIMULATED_SUCCESS != SYSTEM_CHANGE.',
    'EXECUTED != EFFECTIVE or SAFE. No real action capability is implemented.',
    'Current-state inputs are explicitly synthetic; they do not establish live target state.',
    'Sequential revalidation is not an atomic OS-state transaction or host-clock-compromise defense.',
    'Historical replay is artifact validation, not current permission to simulate or enforce.',
]


class SimulationParameters(Typed):
    marker: Literal['CONTAINMENT_SIMULATION_ONLY'] = 'CONTAINMENT_SIMULATION_ONLY'


class Action(Typed):
    action_type: Literal['SIMULATE_CONTAINMENT']
    parameters: SimulationParameters = Field(default_factory=SimulationParameters)


class ExecutorPolicy(Typed):
    schema_version: Literal['development-executor-policy/1.0.0']
    policy_id: str = Field(min_length=1, max_length=128)
    version: str = Field(min_length=1, max_length=128)
    development_only: Literal[True]
    backend: Literal['SIMULATED']
    allowed_action_classes: list[Literal['SIMULATE_CONTAINMENT']] = Field(max_length=1)
    required_authorization_scope: Literal['AUTHORIZE_SIMULATED_ACTION_ONLY']
    allowed_response_policy_ids: list[str] = Field(min_length=1, max_length=16)
    allowed_authorization_policy_ids: list[str] = Field(min_length=1, max_length=16)
    required_source_profiles: list[str] = Field(min_length=1, max_length=16)
    maximum_authorization_age_seconds: int = Field(strict=True, ge=1, le=3600)
    maximum_authorization_lifetime_seconds: int = Field(strict=True, ge=1, le=3600)
    maximum_state_age_seconds: int = Field(strict=True, ge=1, le=60)

    @model_validator(mode='after')
    def exact_allowlists(self):
        for values in [self.allowed_response_policy_ids, self.allowed_authorization_policy_ids, self.required_source_profiles]:
            if any(not value or '*' in value for value in values) or len(set(values)) != len(values):
                raise ValueError('exact unique allowlist values required; no wildcards')
        return self


class TargetIdentity(Typed):
    candidate_id: str
    case_id: str | None
    process_ref: str | None
    source_scope: Scope
    source_profile: str


class SyntheticState(Typed):
    schema_version: Literal['synthetic-executor-state/1.0.0'] = 'synthetic-executor-state/1.0.0'
    synthetic: Literal[True]
    target: TargetIdentity
    target_present: StrictBool
    simulation_enabled: StrictBool
    observed_at: AwareDatetime


class PreconditionProvider(Protocol):
    """Implementations for this task supply synthetic snapshots only."""
    def snapshot(self) -> SyntheticState: ...


class StaticSyntheticProvider:
    def __init__(self, state):
        value = state.model_dump(mode='json') if isinstance(state, SyntheticState) else state
        self.state = SyntheticState.model_validate(value)

    def snapshot(self):
        return self.state


class FileSyntheticProvider:
    def __init__(self, path):
        self.path = Path(path)

    def snapshot(self):
        return SyntheticState.model_validate(strict_object(local_file(self.path, 65536)))


class PreconditionResult(Typed):
    name: str
    satisfied: StrictBool
    reason: str


class PreflightResult(Typed):
    state: Literal['READY', 'AUTHORIZATION_SCOPE_INSUFFICIENT', 'EXPIRED', 'DENIED', 'INVALID',
                   'NOT_APPLICABLE', 'PRECONDITION_FAILED', 'FEATURE_UNAVAILABLE']
    reason: str
    evaluated_at: AwareDatetime | None
    authorization_verification: auth.VerificationResult | None = None
    preconditions: list[PreconditionResult] = Field(default_factory=list)
    state_snapshot: SyntheticState | None = None
    bindings: dict = Field(default_factory=dict)
    target: TargetIdentity | None = None
    enforcement_allowed: Literal[False] = False

    def __bool__(self):
        raise TypeError('Compare the closed preflight state explicitly')


class ExecutionPlan(Typed):
    schema_version: Literal['simulation-execution-plan/1.0.0'] = 'simulation-execution-plan/1.0.0'
    execution_plan_id: str
    response_decision_id: str
    response_decision_sha256: str
    authorization_id: str
    authorization_sha256: str
    authorization_policy_sha256: str
    executor_policy_id: str
    executor_policy_sha256: str
    executor_policy_snapshot_id: str
    action: Action
    target: TargetIdentity
    references: dict
    preflight: PreflightResult
    created_at: AwareDatetime
    authorization_expires_at: AwareDatetime
    backend: Literal['SIMULATED'] = 'SIMULATED'
    enforcement_allowed: Literal[False] = False
    implementation_sha256: str
    limitations: list[str]


class ExecutionReceipt(Typed):
    schema_version: Literal['simulation-execution-receipt/1.0.0'] = 'simulation-execution-receipt/1.0.0'
    execution_receipt_id: str
    execution_plan_id: str
    execution_plan_sha256: str
    backend: Literal['SIMULATED'] = 'SIMULATED'
    action: Action
    started_at: AwareDatetime
    completed_at: AwareDatetime
    preflight_checks: list[PreflightResult] = Field(min_length=1, max_length=2)
    result: Literal['SIMULATED_SUCCESS', 'REFUSED', 'INVALID', 'EXPIRED', 'FEATURE_UNAVAILABLE']
    enforcement_state: Literal['NOT_EXECUTED'] = 'NOT_EXECUTED'
    system_change: Literal[False] = False
    references: dict
    replay_metadata: dict
    limitations: list[str]


def executor_policy(raw):
    if not 0 < len(raw) <= 65536:
        raise ValueError('executor policy must be nonempty and at most 64 KiB')
    return ExecutorPolicy.model_validate(strict_object(raw))


def authorization_path(store, authorization_id):
    if not re.fullmatch(r'authorization_[0-9a-f]{64}', authorization_id):
        raise ValueError('invalid authorization ID')
    return store.root / 'authorization' / 'decisions' / authorization_id / 'receipt.json'


def target_for(response, store):
    candidate, _ = response_module.load_input(response.candidate_id, store)
    return TargetIdentity(candidate_id=response.candidate_id, case_id=response.case_id,
        process_ref=candidate.observed_operation.process_ref, source_scope=response.provenance[0]['scope'],
        source_profile=candidate.binding_version)


def preflight(response_id, authorization_id, policy_bytes, authorization_policy_bytes, action_type,
              provider, store, *, clock=None):
    now = None
    verification = None
    try:
        now = auth.valid_time((clock or auth.utcnow)())
        policy = executor_policy(policy_bytes)
        if action_type != 'SIMULATE_CONTAINMENT' or action_type not in policy.allowed_action_classes:
            return PreflightResult(state='NOT_APPLICABLE', reason='Action is not allowlisted.', evaluated_at=now)
        authorization_receipt = authorization_path(store, authorization_id)
        verification = auth.verify_authorization(authorization_receipt, authorization_policy_bytes, store, clock=lambda: now)
        if verification.authorization_state == 'INVALID':
            state = 'FEATURE_UNAVAILABLE' if 'feature unavailable' in verification.reason else 'INVALID'
            return PreflightResult(state=state, reason=verification.reason, evaluated_at=now,
                                   authorization_verification=verification)
        decision = auth.AuthorizationDecision.model_validate(strict_object(local_file(authorization_receipt, 65536)))
        # Scope is checked even when a cryptographically valid review grant is now expired.
        if decision.signed.approval_scope != policy.required_authorization_scope:
            return PreflightResult(state='AUTHORIZATION_SCOPE_INSUFFICIENT', evaluated_at=now,
                authorization_verification=verification, reason='Review-only approval cannot authorize any executor action.')
        if verification.authorization_state != 'AUTHORIZED' or verification.mode != 'CURRENT':
            state = verification.authorization_state if verification.authorization_state in ('EXPIRED', 'DENIED') else 'INVALID'
            return PreflightResult(state=state, reason='Current authorization is ' + verification.authorization_state,
                                   evaluated_at=now, authorization_verification=verification)
        if decision.signed.proposed_action_class != action_type or decision.response_decision_id != response_id:
            raise ValueError('authorization response/action binding mismatch')
        path = auth.response_path(store, response_id)
        response = response_module.replay(path, store)
        authorization_policy = auth.policy_from(authorization_policy_bytes)
        target = target_for(response, store)
        if (response.response_policy_id not in policy.allowed_response_policy_ids
                or authorization_policy.policy_id not in policy.allowed_authorization_policy_ids
                or target.source_profile not in policy.required_source_profiles or target.source_profile != PROFILE):
            return PreflightResult(state='NOT_APPLICABLE', reason='Source/response/authorization policy is outside executor allowlists.',
                evaluated_at=now, authorization_verification=verification)
        signed = decision.signed
        if ((now - signed.issued_at).total_seconds() > policy.maximum_authorization_age_seconds
                or (signed.expires_at - signed.issued_at).total_seconds() > policy.maximum_authorization_lifetime_seconds):
            return PreflightResult(state='EXPIRED', reason='Executor authorization age/lifetime ceiling exceeded.', evaluated_at=now,
                                   authorization_verification=verification)
        supplied = provider.snapshot()
        value = supplied.model_dump(mode='json') if isinstance(supplied, SyntheticState) else supplied
        state = SyntheticState.model_validate(value)
        observed_at = auth.valid_time(state.observed_at)
        checks = [PreconditionResult(name='target_identity', satisfied=state.target == target,
                                     reason='Exact Candidate/Case/process/source/boot/session comparison.'),
                  PreconditionResult(name='target_present', satisfied=state.target_present, reason='Synthetic target-presence assertion.'),
                  PreconditionResult(name='simulation_enabled', satisfied=state.simulation_enabled, reason='Synthetic simulation gate.'),
                  PreconditionResult(name='current_state_fresh',
                      satisfied=0 <= (now-observed_at).total_seconds() <= policy.maximum_state_age_seconds,
                      reason='Synthetic snapshot must not be future-dated or stale.')]
        bindings = dict(response_decision_sha256=auth.sha(local_file(path, 4*1024*1024)),
            authorization_sha256=auth.sha(local_file(authorization_receipt, 65536)),
            authorization_policy_sha256=auth.sha(authorization_policy_bytes), executor_policy_sha256=auth.sha(policy_bytes),
            candidate_sha256=response.candidate_sha256, routing=response.routing_snapshot,
            claims=response.claim_references, provenance=response.provenance, cases=response.case_references)
        ready = all(c.satisfied is True for c in checks)
        return PreflightResult(state='READY' if ready else 'PRECONDITION_FAILED',
            reason='Ready for synthetic marker only.' if ready else 'Synthetic current-state precondition failed.',
            evaluated_at=now, authorization_verification=verification, preconditions=checks,
            state_snapshot=state, bindings=bindings, target=target)
    except (ValueError, OSError, TypeError, KeyError, AttributeError) as error:
        return PreflightResult(state='INVALID', reason=str(error), evaluated_at=now, authorization_verification=verification)


def plan_body(response_id, authorization_id, policy_bytes, authorization_policy_bytes, assessment, store):
    if assessment.state != 'READY' or assessment.target is None:
        raise ValueError('Only READY assessments can produce a simulation plan')
    policy = executor_policy(policy_bytes)
    decision = auth.AuthorizationDecision.model_validate(strict_object(local_file(authorization_path(store, authorization_id),65536)))
    body = dict(schema_version='simulation-execution-plan/1.0.0', response_decision_id=response_id,
        response_decision_sha256=assessment.bindings['response_decision_sha256'], authorization_id=authorization_id,
        authorization_sha256=assessment.bindings['authorization_sha256'],
        authorization_policy_sha256=auth.sha(authorization_policy_bytes), executor_policy_id=policy.policy_id,
        executor_policy_sha256=auth.sha(policy_bytes), executor_policy_snapshot_id=identity('executor_policy',auth.sha(policy_bytes)),
        action=Action(action_type='SIMULATE_CONTAINMENT').model_dump(mode='json'), target=assessment.target.model_dump(mode='json'),
        references=assessment.bindings, preflight=assessment.model_dump(mode='json'), created_at=assessment.evaluated_at.isoformat(),
        authorization_expires_at=decision.signed.expires_at.isoformat(), backend='SIMULATED', enforcement_allowed=False,
        implementation_sha256=auth.sha(Path(__file__).read_bytes()), limitations=LIMITATIONS)
    return ExecutionPlan.model_validate(dict(body,execution_plan_id=identity('execution_plan',body)))


def save_files(root, files):
    if any(len(raw) > 4*1024*1024 for _, raw in files):
        raise ValueError('executor artifact exceeds 4 MiB budget')
    root.mkdir(parents=True,exist_ok=True)
    for name, raw in files:
        Store.immutable_write(root/name,raw)


def create_plan(response_id, authorization_id, policy_bytes, authorization_policy_bytes, action_type,
                provider, store, *, clock=None):
    assessment=preflight(response_id,authorization_id,policy_bytes,authorization_policy_bytes,action_type,provider,store,clock=clock)
    if assessment.state != 'READY':
        return None, assessment
    plan=plan_body(response_id,authorization_id,policy_bytes,authorization_policy_bytes,assessment,store)
    root=store.root/'executor/plans'/plan.execution_plan_id
    save_files(root,[('plan.json',auth.encoded(plan)),('policy.json',policy_bytes),
        ('authorization-policy.json',authorization_policy_bytes),('state.json',auth.encoded(assessment.state_snapshot))])
    return root/'plan.json', assessment


def load_plan(path, policy_bytes, authorization_policy_bytes, store):
    path=Path(path); raw=local_file(path,4*1024*1024)
    plan=ExecutionPlan.model_validate(strict_object(raw))
    if path.parent.name != plan.execution_plan_id or raw != auth.encoded(plan):
        raise ValueError('plan identity/path/canonical bytes mismatch')
    if local_file(path.parent/'policy.json',65536) != policy_bytes or local_file(path.parent/'authorization-policy.json',65536) != authorization_policy_bytes:
        raise ValueError('plan policy snapshot differs from explicit policy')
    state=SyntheticState.model_validate(strict_object(local_file(path.parent/'state.json',65536)))
    if local_file(path.parent/'state.json',65536) != auth.encoded(state):
        raise ValueError('plan state snapshot bytes changed')
    assessment=preflight(plan.response_decision_id,plan.authorization_id,policy_bytes,authorization_policy_bytes,
        plan.action.action_type,StaticSyntheticProvider(state),store,clock=lambda:plan.created_at)
    actual=plan_body(plan.response_decision_id,plan.authorization_id,policy_bytes,authorization_policy_bytes,assessment,store)
    if actual != plan:
        raise ValueError('execution plan replay mismatch')
    return plan


def simulated_marker(plan):
    """The entire backend: pure marker, no injected callable or system-action adapter."""
    if plan.backend != 'SIMULATED' or plan.enforcement_allowed is not False:
        raise ValueError('Only a non-enforcing simulation is supported')
    return 'SIMULATED_SUCCESS'


def receipt_body(plan, plan_hash, checks, started_at, completed_at):
    last=checks[-1]
    result=('SIMULATED_SUCCESS' if last.state=='READY' else last.state
            if last.state in ('INVALID','EXPIRED','FEATURE_UNAVAILABLE') else 'REFUSED')
    body=dict(schema_version='simulation-execution-receipt/1.0.0',execution_plan_id=plan.execution_plan_id,
        execution_plan_sha256=plan_hash,backend='SIMULATED',action=plan.action.model_dump(mode='json'),
        started_at=started_at.isoformat(),completed_at=completed_at.isoformat(),
        preflight_checks=[c.model_dump(mode='json') for c in checks],result=result,enforcement_state='NOT_EXECUTED',
        system_change=False,references=plan.references,
        replay_metadata=dict(implementation_sha256=auth.sha(Path(__file__).read_bytes()),
                             historical_mode='ARCHIVED_SIMULATION_VALIDITY',backend_invocation_count=1 if result=='SIMULATED_SUCCESS' else 0),
        limitations=LIMITATIONS)
    return ExecutionReceipt.model_validate(dict(body,execution_receipt_id=identity('execution_receipt',body)))


def simulate(plan_path, policy_bytes, authorization_policy_bytes, provider, store, *, clock=None):
    plan=load_plan(plan_path,policy_bytes,authorization_policy_bytes,store)
    get_clock=clock or auth.utcnow
    started_at=auth.valid_time(get_clock())
    checks=[]
    for _ in range(2):
        check=preflight(plan.response_decision_id,plan.authorization_id,policy_bytes,authorization_policy_bytes,
            plan.action.action_type,provider,store,clock=get_clock)
        # Exact immutable plan bindings must still agree after each independent revalidation.
        if check.state=='READY' and check.bindings != plan.references:
            check=check.model_copy(update=dict(state='INVALID',reason='Current immutable bindings differ from plan'))
        checks.append(check)
        if check.state != 'READY':
            break
    if checks[-1].state=='READY':
        if simulated_marker(plan) != 'SIMULATED_SUCCESS':
            raise ValueError('Unexpected simulated backend result')
    completed_at=auth.valid_time(get_clock())
    if completed_at < started_at:
        raise ValueError('clock moved backwards during simulation')
    receipt=receipt_body(plan,auth.sha(local_file(plan_path,4*1024*1024)),checks,started_at,completed_at)
    root=store.root/'executor/receipts'/receipt.execution_receipt_id
    save_files(root,[('receipt.json',auth.encoded(receipt))])
    return root/'receipt.json', receipt


def replay_receipt(path, policy_bytes, authorization_policy_bytes, store, *, clock=None):
    path=Path(path);raw=local_file(path,4*1024*1024)
    receipt=ExecutionReceipt.model_validate(strict_object(raw))
    if path.parent.name != receipt.execution_receipt_id or raw != auth.encoded(receipt):
        raise ValueError('receipt identity/path/canonical bytes mismatch')
    if not re.fullmatch(r'execution_plan_[0-9a-f]{64}',receipt.execution_plan_id):
        raise ValueError('invalid plan reference')
    plan_path=store.root/'executor/plans'/receipt.execution_plan_id/'plan.json'
    plan=load_plan(plan_path,policy_bytes,authorization_policy_bytes,store)
    checks=[]
    for archived in receipt.preflight_checks:
        state=archived.state_snapshot or plan.preflight.state_snapshot
        actual=preflight(plan.response_decision_id,plan.authorization_id,policy_bytes,authorization_policy_bytes,
            plan.action.action_type,StaticSyntheticProvider(state),store,clock=lambda:archived.evaluated_at)
        if actual != archived:
            raise ValueError('receipt preflight replay mismatch')
        checks.append(actual)
    if (checks[0].evaluated_at < receipt.started_at or checks[-1].evaluated_at > receipt.completed_at
            or receipt.completed_at < receipt.started_at or (len(checks)==2 and checks[0].state!='READY')
            or (checks[-1].state=='READY' and len(checks)!=2)):
        raise ValueError('invalid receipt timing/revalidation sequence')
    expected=receipt_body(plan,auth.sha(local_file(plan_path,4*1024*1024)),checks,receipt.started_at,receipt.completed_at)
    if expected != receipt:
        raise ValueError('execution receipt replay mismatch')
    current=auth.verify_authorization(authorization_path(store,plan.authorization_id),authorization_policy_bytes,store,clock=clock)
    return dict(historical_valid=True,mode='ARCHIVED_SIMULATION_VALIDITY',enforcement_allowed=False,
                currently_executable=False,current_authorization=current.model_dump(mode='json'),receipt=receipt.model_dump(mode='json'))


def add_commands(commands):
    sub=commands.add_parser('executor',help='synthetic planning and simulation only; no execute command')
    nested=sub.add_subparsers(dest='executor_command',required=True)
    plan=nested.add_parser('plan');plan.add_argument('response_id');plan.add_argument('--authorization',required=True)
    plan.add_argument('--action',required=True);plan.add_argument('--state',type=Path,required=True)
    simulate_parser=nested.add_parser('simulate');simulate_parser.add_argument('plan_id')
    simulate_parser.add_argument('--state',type=Path,required=True)
    for name in ('show','explain','verify'):
        nested.add_parser(name).add_argument('artifact_id')
    nested.add_parser('replay').add_argument('receipt',type=Path)
    for parser in nested.choices.values():
        parser.add_argument('--policy',type=Path,required=True)
        parser.add_argument('--authorization-policy',type=Path,required=True)


def artifact_path(store, artifact_id):
    if re.fullmatch(r'execution_plan_[0-9a-f]{64}',artifact_id):
        return store.root/'executor/plans'/artifact_id/'plan.json'
    if re.fullmatch(r'execution_receipt_[0-9a-f]{64}',artifact_id):
        return store.root/'executor/receipts'/artifact_id/'receipt.json'
    raise ValueError('invalid executor artifact ID')


def dispatch(args,store):
    policy_bytes=local_file(args.policy,65536);authorization_policy_bytes=local_file(args.authorization_policy,65536)
    command=args.executor_command
    if command=='plan':
        path,assessment=create_plan(args.response_id,args.authorization,policy_bytes,authorization_policy_bytes,
            args.action,FileSyntheticProvider(args.state),store)
        print(json.dumps(dict(plan=str(path) if path is not None else None,preflight=assessment.model_dump(mode='json')),indent=2))
        return 0 if assessment.state=='READY' else 1
    if command=='simulate':
        path,receipt=simulate(artifact_path(store,args.plan_id),policy_bytes,authorization_policy_bytes,
                              FileSyntheticProvider(args.state),store)
        print(json.dumps(dict(receipt=str(path),result=receipt.model_dump(mode='json')),indent=2))
        return 0 if receipt.result=='SIMULATED_SUCCESS' else 1
    path=args.receipt if command=='replay' else artifact_path(store,args.artifact_id)
    if path.name=='plan.json':
        plan=load_plan(path,policy_bytes,authorization_policy_bytes,store)
        current=auth.verify_authorization(authorization_path(store,plan.authorization_id),authorization_policy_bytes,store)
        result=dict(historical_valid=True,mode='ARCHIVED_PLAN_VALIDITY',enforcement_allowed=False,
                    currently_executable=False,current_authorization=current.model_dump(mode='json'),plan=plan.model_dump(mode='json'))
    else:
        result=replay_receipt(path,policy_bytes,authorization_policy_bytes,store)
    print(json.dumps(result,indent=2))
    if command=='verify' and result['current_authorization']['authorization_state']!='AUTHORIZED':
        return 1
    return 0
