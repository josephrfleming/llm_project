"""One lab TCP action contract. No CLI registration or operating-system backend.

All effects require an explicitly injected TEST_DOUBLE. Deployment/bootstrap and
netlink transport are intentionally unavailable until independently reviewed.
Legacy policy modules are not modified (their byte hashes are replay inputs).
"""
from datetime import timedelta
from typing import Literal, Protocol
from uuid import UUID
import time

from pydantic import AwareDatetime, ConfigDict, Field, StrictBool, model_validator
from evidence_first_soc.ir import Typed
from evidence_first_soc.endpoint_v1.adapter import identity, strict_object
from evidence_first_soc.endpoint_v1.handoff import local_file, publish
from . import authorization as auth, response

ACTION = 'LAB_DENY_NEW_TCP_ENDPOINT_V1'
SCOPE = 'AUTHORIZE_ONE_LAB_TCP_DENIAL_V1'
DESIGN_SHA256 = '7d5b548b4891fceaba6717ea550242058cff94d759a04c3151bcd9ccb84a5b71'
DOMAIN = b'evidence-first-soc/lab-tcp-enforcement-authorization/1\x00'
HASH = auth.HASH


class Contract(Typed):
    model_config = ConfigDict(extra='forbid', frozen=True, revalidate_instances='always')


class Parameters(Contract):
    action_type: Literal['LAB_DENY_NEW_TCP_ENDPOINT_V1'] = ACTION
    target_id: Literal['lab-tcp-loopback-001'] = 'lab-tcp-loopback-001'
    protocol: Literal['TCP'] = 'TCP'
    address_family: Literal['IPv4'] = 'IPv4'
    destination_address: Literal['127.0.0.1'] = '127.0.0.1'
    destination_port: int = Field(default=18080, strict=True, ge=18080, le=18080)
    duration_seconds: int = Field(default=10, strict=True, ge=10, le=10)
    namespace_instance: UUID
    enrollment_sha256: str = Field(pattern=HASH)
    guest_boot_id: UUID
    firewall_template_sha256: str = Field(pattern=HASH)


class NamespaceIdentity(Contract):
    device: int = Field(strict=True, ge=0)
    inode: int = Field(strict=True, gt=0)
    instance: UUID
    boot: UUID


class Template(Contract):
    """A typed kernel request specification, NOT nft syntax or a command."""
    family: Literal['ip'] = 'ip'
    table: Literal['efs_lab_tcp_v1'] = 'efs_lab_tcp_v1'
    chain: Literal['output'] = 'output'
    hook: Literal['output'] = 'output'
    priority: int = Field(default=0, strict=True, ge=0, le=0)
    chain_policy: Literal['accept'] = 'accept'
    set_name: Literal['blocked_endpoint'] = 'blocked_endpoint'
    set_type: Literal['ipv4_addr.inet_service'] = 'ipv4_addr.inet_service'
    native_timeout: Literal[True] = True
    initial_syn_without_ack_only: Literal[True] = True
    verdict: Literal['drop'] = 'drop'
    address: Literal['127.0.0.1'] = '127.0.0.1'
    port: int = Field(default=18080, strict=True, ge=18080, le=18080)
    packet_timeout_refresh: Literal[False] = False


TEMPLATE = Template()
TEMPLATE_HASH = auth.sha(auth.encoded(TEMPLATE))


class Enrollment(Contract):
    schema_version: Literal['lab-tcp-enrollment/1'] = 'lab-tcp-enrollment/1'
    target_id: Literal['lab-tcp-loopback-001'] = 'lab-tcp-loopback-001'
    namespace: NamespaceIdentity
    management_namespace_device: int = Field(strict=True, ge=0)
    management_namespace_inode: int = Field(strict=True, gt=0)
    template_sha256: str = Field(default=TEMPLATE_HASH, pattern=HASH)
    control_port: int = Field(default=18081, strict=True, ge=18081, le=18081)

    @model_validator(mode='after')
    def separate(self):
        if (self.namespace.device, self.namespace.inode) == (self.management_namespace_device, self.management_namespace_inode):
            raise ValueError('management namespace cannot be enrolled')
        if self.template_sha256 != TEMPLATE_HASH:
            raise ValueError('unreviewed firewall template')
        return self


class Scenario(Contract):
    scenario_id: Literal['development.namespace-tcp-denial.v1'] = 'development.namespace-tcp-denial.v1'
    development: Literal[True] = True
    target_id: Literal['lab-tcp-loopback-001'] = 'lab-tcp-loopback-001'
    response_policy_id: str = Field(min_length=1)
    intent: Literal['OPERATOR_CONFIGURED_TEST_NOT_NETWORK_THREAT'] = 'OPERATOR_CONFIGURED_TEST_NOT_NETWORK_THREAT'


class TrustPolicy(Contract):
    schema_version: Literal['lab-tcp-trust-policy/1'] = 'lab-tcp-trust-policy/1'
    policy_id: str = Field(min_length=1)
    version: str = Field(min_length=1)
    development_only: Literal[True] = True
    trusted_approvers: tuple[auth.TrustedApprover, ...] = Field(min_length=1, max_length=8)
    action: Literal['LAB_DENY_NEW_TCP_ENDPOINT_V1'] = ACTION
    scope: Literal['AUTHORIZE_ONE_LAB_TCP_DENIAL_V1'] = SCOPE
    maximum_lifetime_seconds: int = Field(default=120, strict=True, ge=1, le=120)

    @model_validator(mode='after')
    def unique(self):
        if len({x.approver_id for x in self.trusted_approvers}) != len(self.trusted_approvers) or len({x.public_key_hex for x in self.trusted_approvers}) != len(self.trusted_approvers):
            raise ValueError('duplicate identity/key')
        return self


class ExecutorPolicy(Contract):
    schema_version: Literal['lab-tcp-executor-policy/1'] = 'lab-tcp-executor-policy/1'
    policy_id: str = Field(min_length=1)
    version: str = Field(min_length=1)
    action: Literal['LAB_DENY_NEW_TCP_ENDPOINT_V1'] = ACTION
    scope: Literal['AUTHORIZE_ONE_LAB_TCP_DENIAL_V1'] = SCOPE
    development_only: Literal[True] = True
    template_sha256: str = Field(default=TEMPLATE_HASH, pattern=HASH)
    duration_seconds: int = Field(default=10, strict=True, ge=10, le=10)

    @model_validator(mode='after')
    def template(self):
        if self.template_sha256 != TEMPLATE_HASH:
            raise ValueError('template mismatch')
        return self


class Configuration(Contract):
    """Injected service configuration, NEVER parsed from request-controlled paths."""
    trust: TrustPolicy
    executor: ExecutorPolicy
    enrollment: Enrollment
    scenario: Scenario


class Proposal(Contract):
    schema_version: Literal['lab-tcp-action-proposal/1'] = 'lab-tcp-action-proposal/1'
    proposal_id: str
    decision: Literal['PROPOSE_ACTION'] = 'PROPOSE_ACTION'
    parameters: Parameters
    response_decision_id: str
    response_decision_sha256: str = Field(pattern=HASH)
    candidate_id: str
    case_id: str | None
    evidence_references: dict
    scenario_sha256: str = Field(pattern=HASH)
    executor_policy_sha256: str = Field(pattern=HASH)
    design_sha256: Literal['7d5b548b4891fceaba6717ea550242058cff94d759a04c3151bcd9ccb84a5b71'] = DESIGN_SHA256
    authorization_state: Literal['NOT_AUTHORIZED'] = 'NOT_AUTHORIZED'
    enforcement_state: Literal['NOT_EXECUTED'] = 'NOT_EXECUTED'
    rationale: Literal['Explicit operator development test; no network threat inferred.'] = 'Explicit operator development test; no network threat inferred.'


def proposal_body(response_id, config, store):
    config = Configuration.model_validate(config)
    path = auth.response_path(store, response_id)
    decision = response.replay(path, store)
    if decision.response_policy_id != config.scenario.response_policy_id or decision.decision != 'REQUIRE_REVIEW':
        raise ValueError('scenario not applicable to response')
    e = config.enrollment
    return dict(parameters=Parameters(namespace_instance=e.namespace.instance, enrollment_sha256=auth.sha(auth.encoded(e)),
        guest_boot_id=e.namespace.boot, firewall_template_sha256=e.template_sha256),
        response_decision_id=response_id, response_decision_sha256=auth.sha(local_file(path, 4*1024*1024)),
        candidate_id=decision.candidate_id, case_id=decision.case_id,
        evidence_references=dict(candidate_sha256=decision.candidate_sha256, routing=decision.routing_snapshot,
                                claims=decision.claim_references, provenance=decision.provenance, cases=decision.case_references),
        scenario_sha256=auth.sha(auth.encoded(config.scenario)), executor_policy_sha256=auth.sha(auth.encoded(config.executor)))


def create_proposal(response_id, config, store):
    body = proposal_body(response_id, config, store)
    preliminary = Proposal(proposal_id='', **body)
    return preliminary.model_copy(update={'proposal_id': identity('lab_tcp_proposal', preliminary.model_dump(mode='json', exclude={'proposal_id'}))})


class Request(Contract):
    schema_version: Literal['lab-tcp-enforcement-request/1'] = 'lab-tcp-enforcement-request/1'
    request_id: str
    proposal: Proposal
    trust_policy_sha256: str = Field(pattern=HASH)
    nonce: str = Field(pattern=r'^[0-9a-f]{32}$')
    created_at: AwareDatetime
    expires_at_ceiling: AwareDatetime
    latest_start_at: AwareDatetime
    cleanup_deadline_ceiling: AwareDatetime


def create_request(proposal, config, created_at, expires_at_ceiling, latest_start_at, nonce):
    now, expiry, start = map(auth.valid_time, (created_at, expires_at_ceiling, latest_start_at))
    if not 0 < (expiry-now).total_seconds() <= config.trust.maximum_lifetime_seconds:
        raise ValueError('request lifetime exceeds 120-second/policy ceiling')
    if not now <= start <= now+timedelta(seconds=60) or not start < expiry-timedelta(seconds=15):
        raise ValueError('latest start must leave full cleanup budget')
    model = Request(request_id='', proposal=proposal, trust_policy_sha256=auth.sha(auth.encoded(config.trust)), nonce=nonce,
                    created_at=now, expires_at_ceiling=expiry, latest_start_at=start, cleanup_deadline_ceiling=expiry)
    return model.model_copy(update={'request_id': identity('lab_tcp_request', model.model_dump(mode='json', exclude={'request_id'}))})


class Signed(Contract):
    schema_version: Literal['lab-tcp-enforcement-signed/1'] = 'lab-tcp-enforcement-signed/1'
    request_id: str
    request_sha256: str = Field(pattern=HASH)
    proposal_id: str
    proposal_sha256: str = Field(pattern=HASH)
    approver_id: str
    public_key_sha256: str = Field(pattern=HASH)
    authentication_method: Literal['ED25519'] = 'ED25519'
    decision: Literal['APPROVE', 'DENY']
    scope: Literal['AUTHORIZE_ONE_LAB_TCP_DENIAL_V1'] = SCOPE
    action: Literal['LAB_DENY_NEW_TCP_ENDPOINT_V1'] = ACTION
    issued_at: AwareDatetime
    expires_at: AwareDatetime


def signing_bytes(signed):
    return DOMAIN + auth.encoded(Signed.model_validate(signed))


class Envelope(Contract):
    schema_version: Literal['lab-tcp-enforcement-envelope/1'] = 'lab-tcp-enforcement-envelope/1'
    authorization_id: str
    request: Request
    signed: Signed
    signature_hex: str = Field(pattern=r'^[0-9a-f]{128}$')


def envelope(request, signed, signature):
    return Envelope(authorization_id=identity('lab_tcp_authorization', signed.model_dump(mode='json'), signature),
                    request=request, signed=signed, signature_hex=signature)


class Verification(Contract):
    state: Literal['AUTHORIZED', 'DENIED', 'EXPIRED', 'INVALID', 'SCOPE_INSUFFICIENT', 'FEATURE_UNAVAILABLE']
    reason: str
    evaluated_at: AwareDatetime
    mode: Literal['CURRENT', 'HISTORICAL'] = 'CURRENT'

    def __bool__(self):
        raise TypeError('Compare explicit verification state')


def verify(value, config, store, now, *, historical=False):
    now = auth.valid_time(now)
    try:
        value = Envelope.model_validate(value)
        config = Configuration.model_validate(config)
        r, s = value.request, value.signed
        if r.proposal != create_proposal(r.proposal.response_decision_id, config, store):
            raise ValueError('exact response/action/target/scenario/executor binding mismatch')
        expected = create_request(r.proposal, config, r.created_at, r.expires_at_ceiling, r.latest_start_at, r.nonce)
        if expected != r or s.request_id != r.request_id or s.request_sha256 != auth.sha(auth.encoded(r)):
            raise ValueError('request/policy/single-use binding mismatch')
        if s.proposal_id != r.proposal.proposal_id or s.proposal_sha256 != auth.sha(auth.encoded(r.proposal)):
            raise ValueError('proposal binding mismatch')
        if value.authorization_id != identity('lab_tcp_authorization', s.model_dump(mode='json'), value.signature_hex):
            raise ValueError('authorization identity mismatch')
        approver = next((a for a in config.trust.trusted_approvers if a.approver_id == s.approver_id), None)
        if approver is None or auth.sha(bytes.fromhex(approver.public_key_hex)) != s.public_key_sha256:
            raise ValueError('untrusted key/identity')
        # Same audited Ed25519 primitive and canonical utility as authorization.py;
        # new domain/version, never reinterpret the legacy scope-action contract.
        try:
            import cryptography
            if not (44, 0) <= tuple(int(v) for v in cryptography.__version__.split('.')[:2]) < (51, 0):
                raise ImportError('unsupported cryptography version')
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        except ImportError as error:
            return Verification(state='FEATURE_UNAVAILABLE', reason=str(error), evaluated_at=now, mode='HISTORICAL' if historical else 'CURRENT')
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(approver.public_key_hex)).verify(bytes.fromhex(value.signature_hex), signing_bytes(s))
        issued, expiry = auth.valid_time(s.issued_at), auth.valid_time(s.expires_at)
        if not r.created_at <= issued < r.expires_at_ceiling or not 0 < (expiry-issued).total_seconds() <= config.trust.maximum_lifetime_seconds:
            raise ValueError('invalid issuance/lifetime')
        if expiry > r.expires_at_ceiling or r.cleanup_deadline_ceiling > expiry:
            raise ValueError('approval must cover requested cleanup ceiling')
        if not issued <= r.latest_start_at <= issued+timedelta(seconds=60) or not r.latest_start_at < expiry-timedelta(seconds=15):
            raise ValueError('invalid latest start')
        if now < issued:
            raise ValueError('not yet issued')
        state = 'EXPIRED' if now >= expiry else 'DENIED' if s.decision == 'DENY' else 'AUTHORIZED'
        return Verification(state=state, reason='Exact signature/bindings valid; not an observed effect.', evaluated_at=now,
                            mode='HISTORICAL' if historical else 'CURRENT')
    except Exception as error:
        return Verification(state='INVALID', reason=str(error) or type(error).__name__, evaluated_at=now,
                            mode='HISTORICAL' if historical else 'CURRENT')


def verify_legacy_scope(receipt, policy_bytes, store, now):
    """Signature-valid current legacy grants are explicitly insufficient, never converted."""
    result = auth.verify_authorization(receipt, policy_bytes, store, clock=lambda: now)
    return Verification(state='SCOPE_INSUFFICIENT' if result.authorization_state=='AUTHORIZED' else result.authorization_state,
                        reason='Review/simulation is not enforcement authority: '+result.reason, evaluated_at=now)


def save_envelope(value, store):
    root = store.root/'lab-tcp'/value.authorization_id
    publish(root/'envelope.json', auth.encoded(value))
    return root/'envelope.json'


def load_envelope(path):
    raw = local_file(path, 4*1024*1024)
    value = Envelope.model_validate(strict_object(raw))
    if auth.encoded(value) != raw:
        raise ValueError('noncanonical envelope')
    return value


class ElementRequest(Contract):
    """Structured netlink intent. No command language, paths or rule installation."""
    operation: Literal['INSERT_ONCE', 'REMOVE_ONLY']
    template: Template = TEMPLATE
    namespace: NamespaceIdentity
    owner_key: str = Field(pattern=r'^lab_tcp_use_[0-9a-f]{64}$')
    address: Literal['127.0.0.1'] = '127.0.0.1'
    port: int = Field(default=18080, strict=True, ge=18080, le=18080)
    timeout_seconds: int | None = Field(default=None, strict=True)
    latest_start_at: AwareDatetime | None = None
    effect_must_end_before: AwareDatetime | None = None

    @model_validator(mode='after')
    def timeout(self):
        if self.timeout_seconds != (10 if self.operation=='INSERT_ONCE' else None):
            raise ValueError('fixed insert timeout / removal must not create timed state')
        if self.operation=='INSERT_ONCE':
            if self.latest_start_at is None or self.effect_must_end_before is None:
                raise ValueError('insertion requires immutable start/end bounds')
            if not auth.valid_time(self.latest_start_at) < auth.valid_time(self.effect_must_end_before)-timedelta(seconds=15):
                raise ValueError('insertion bounds leave insufficient recovery budget')
        elif self.latest_start_at is not None or self.effect_must_end_before is not None:
            raise ValueError('removal is not gated by expired enforcement permission')
        return self


class Snapshot(Contract):
    namespace: NamespaceIdentity
    loopback_only: StrictBool
    no_routes: StrictBool
    target_listener: StrictBool
    control_listener: StrictBool
    no_ipv6_target_listener: StrictBool
    template_sha256: str
    element_owner: str | None = None
    remaining_seconds: float | None = Field(default=None, ge=0, le=10)


class Session(Protocol):
    """A retained namespace handle; entry identity must be checked before inspect."""
    entered_namespace: NamespaceIdentity
    entry_verified: bool
    def inspect(self) -> Snapshot: ...
    def insert(self, request: ElementRequest) -> None: ...
    def remove(self, request: ElementRequest) -> None: ...


class Backend(Protocol):
    mode: Literal['TEST_DOUBLE']
    def pinned_session(self, enrollment: Enrollment): ...


class Clock:
    def utc(self): return auth.utcnow()
    def monotonic(self): return time.monotonic()


def key_for(value):
    return identity('lab_tcp_use', value.request.request_id, value.authorization_id)


def request_for(value, enrollment, operation):
    return ElementRequest(operation=operation, namespace=enrollment.namespace, owner_key=key_for(value),
                          timeout_seconds=10 if operation=='INSERT_ONCE' else None,
                          latest_start_at=value.request.latest_start_at if operation=='INSERT_ONCE' else None,
                          effect_must_end_before=value.signed.expires_at if operation=='INSERT_ONCE' else None)


def validate_session(session, enrollment):
    if session.entry_verified is not True or session.entered_namespace != enrollment.namespace:
        raise ValueError('namespace entry not verified; no current-namespace fallback')


def validate_snapshot(snapshot, enrollment, *, applying):
    snapshot = Snapshot.model_validate(snapshot)
    if snapshot.namespace != enrollment.namespace or snapshot.template_sha256 != enrollment.template_sha256:
        raise ValueError('namespace/boot/template changed')
    if not snapshot.loopback_only or not snapshot.no_routes:
        raise ValueError('namespace isolation changed')
    if applying and not (snapshot.target_listener and snapshot.control_listener and snapshot.no_ipv6_target_listener):
        raise ValueError('test fixture listener preconditions failed')
    if (snapshot.element_owner is None) != (snapshot.remaining_seconds is None):
        raise ValueError('inconsistent element state')
    return snapshot


def replay(value, config, store, historical_at):
    """Artifact replay only; intentionally no backend parameter or lifecycle call."""
    result = verify(value, config, store, historical_at, historical=True)
    return dict(verification=result.model_dump(mode='json'), currently_executable=False, backend_invoked=False)
