"""Signed development review authorization. No signer or enforcement dispatcher."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import secrets
from typing import Literal

from pydantic import AwareDatetime, Field, model_validator
from evidence_first_soc.ir import Typed
from evidence_first_soc.storage import Store
from evidence_first_soc.endpoint_v1.adapter import canonical, identity, strict_object
from evidence_first_soc.endpoint_v1.handoff import local_file
from .response import replay as response_replay, sha

SCOPE = 'APPROVE_REVIEW_DECISION_ONLY'
SIMULATION_SCOPE = 'AUTHORIZE_SIMULATED_ACTION_ONLY'
# Exact reviewed revision; compatibility never expands legacy review authority.
LEGACY_REVIEW_IMPLEMENTATION = '0240d9215b3171d83ed5d3eaef44d539cfa69e751bf84c8ca1ad408ee328fabb'
DOMAIN = b'evidence-first-soc/development-review-authorization/1\x00'
LIMITATIONS = [
    'REQUIRE_REVIEW != AUTHORIZED; AUTHORIZED != EXECUTED, SAFE or EFFECTIVE.',
    'This authorizes only review of the exact decision, never a system action.',
    'DENIED != INVALID; EXPIRED != DENIED.',
    'Public-key trust and human custody of the private key must be established externally.',
    'A signature proves key possession, not independent proof of human intent.',
    'Host clock and local trust configuration are assumed trustworthy; no clock-compromise protection.',
    'No executor exists in this layer; enforcement_state remains NOT_EXECUTED.',
]
HASH = r'^[0-9a-f]{64}$'


class AuthorizationNotApplicable(ValueError):
    """Valid response lies outside this closed review authorization contract."""


class TrustedApprover(Typed):
    approver_id: str = Field(min_length=1, max_length=128)
    public_key_hex: str = Field(pattern=HASH)


class AuthorizationPolicy(Typed):
    schema_version: Literal['development-authorization-policy/1.0.0']
    policy_id: str = Field(min_length=1, max_length=128)
    version: str = Field(min_length=1, max_length=128)
    development: Literal[True]
    trusted_approvers: list[TrustedApprover] = Field(min_length=1, max_length=16)
    permitted_response_policy_ids: list[str] = Field(min_length=1, max_length=16)
    permitted_action_classes: list[Literal['REQUIRE_REVIEW', 'SIMULATE_CONTAINMENT']] = Field(min_length=1, max_length=1)
    allowed_scope: Literal['APPROVE_REVIEW_DECISION_ONLY', 'AUTHORIZE_SIMULATED_ACTION_ONLY']
    maximum_lifetime_seconds: int = Field(strict=True, ge=1, le=3600)

    @model_validator(mode='after')
    def closed_allowlist(self):
        expected = 'REQUIRE_REVIEW' if self.allowed_scope == SCOPE else 'SIMULATE_CONTAINMENT'
        if self.permitted_action_classes != [expected]:
            raise ValueError('scope/action pairing must be exact; simulation never authorizes enforcement')
        if any(not p or '*' in p for p in self.permitted_response_policy_ids):
            raise ValueError('exact response-policy IDs required; no wildcards')
        if len({a.approver_id for a in self.trusted_approvers}) != len(self.trusted_approvers):
            raise ValueError('duplicate approver identity')
        if len({a.public_key_hex for a in self.trusted_approvers}) != len(self.trusted_approvers):
            raise ValueError('duplicate approver key')
        return self


class AuthorizationRequest(Typed):
    schema_version: Literal['authorization-request/1.0.0'] = 'authorization-request/1.0.0'
    request_id: str
    response_decision_id: str
    response_decision_sha256: str = Field(pattern=HASH)
    response_canonical_sha256: str = Field(pattern=HASH)
    candidate_id: str
    case_id: str | None
    proposed_action_class: Literal['REQUIRE_REVIEW', 'SIMULATE_CONTAINMENT']
    response_policy_id: str
    response_policy_version: str
    response_policy_sha256: str = Field(pattern=HASH)
    binding: dict
    authorization_policy_sha256: str = Field(pattern=HASH)
    authorization_policy_snapshot_id: str
    requested_scope: Literal['APPROVE_REVIEW_DECISION_ONLY', 'AUTHORIZE_SIMULATED_ACTION_ONLY']
    created_at: AwareDatetime
    expires_at_ceiling: AwareDatetime
    nonce: str = Field(pattern=r'^[0-9a-f]{32}$')
    implementation_sha256: str = Field(pattern=HASH)


class SignedAuthorization(Typed):
    schema_version: Literal['signed-review-authorization/1.0.0'] = 'signed-review-authorization/1.0.0'
    request_id: str
    request_sha256: str = Field(pattern=HASH)
    response_decision_id: str
    response_decision_sha256: str = Field(pattern=HASH)
    authorization_policy_sha256: str = Field(pattern=HASH)
    approver_id: str = Field(min_length=1, max_length=128)
    public_key_sha256: str = Field(pattern=HASH)
    authentication_method: Literal['ED25519'] = 'ED25519'
    decision: Literal['APPROVE', 'DENY']
    approval_scope: Literal['APPROVE_REVIEW_DECISION_ONLY', 'AUTHORIZE_SIMULATED_ACTION_ONLY']
    proposed_action_class: Literal['REQUIRE_REVIEW', 'SIMULATE_CONTAINMENT']
    issued_at: AwareDatetime
    expires_at: AwareDatetime


class AuthorizationDecision(Typed):
    schema_version: Literal['authorization-decision/1.0.0'] = 'authorization-decision/1.0.0'
    authorization_id: str
    request_id: str
    request_sha256: str
    response_decision_id: str
    response_decision_sha256: str
    authorization_policy_sha256: str
    signed: SignedAuthorization
    signature_hex: str = Field(pattern=r'^[0-9a-f]{128}$')
    approver: TrustedApprover
    authorization_state: Literal['AUTHORIZED', 'DENIED']
    enforcement_state: Literal['NOT_EXECUTED'] = 'NOT_EXECUTED'
    verified_at: AwareDatetime
    verification_metadata: dict
    limitations: list[str]


class VerificationResult(Typed):
    authorization_state: Literal['AUTHORIZED', 'DENIED', 'EXPIRED', 'INVALID', 'NOT_APPLICABLE']
    enforcement_state: Literal['NOT_EXECUTED'] = 'NOT_EXECUTED'
    authorization_id: str | None = None
    evaluated_at: AwareDatetime | None
    mode: Literal['CURRENT', 'HISTORICAL']
    reason: str

    def __bool__(self):
        raise TypeError('Inspect authorization_state explicitly; verification has no Boolean interpretation')


def utcnow():
    return datetime.now(timezone.utc)


def valid_time(value):
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError('timezone-aware clock required')
    if not 2020 <= value.year <= 2100:
        raise ValueError('time outside development contract range 2020..2100')
    return value.astimezone(timezone.utc)


def encoded(model):
    value = model.model_dump(mode='json') if isinstance(model, Typed) else model
    return (canonical(value) + '\n').encode()


def signing_bytes(signed):
    """Exact domain-separated bytes signed externally; no private key accepted here."""
    return DOMAIN + encoded(SignedAuthorization.model_validate(signed))


def policy_from(raw):
    if not 0 < len(raw) <= 65536:
        raise ValueError('authorization policy exceeds 64 KiB or is empty')
    return AuthorizationPolicy.model_validate(strict_object(raw))


def response_path(store, response_id):
    if not re.fullmatch(r'response_decision_[0-9a-f]{64}', response_id):
        raise ValueError('invalid response ID')
    return store.root / 'response' / response_id / 'receipt.json'


def request_body(response_id, policy_bytes, store, created_at, expires_at, nonce, *, implementation_hash=None):
    policy = policy_from(policy_bytes)
    path = response_path(store, response_id)
    response = response_replay(path, store)
    if (response.applicability != 'MATCH' or response.decision != 'REQUIRE_REVIEW'
            or response.response_policy_id not in policy.permitted_response_policy_ids):
        raise AuthorizationNotApplicable('NOT_APPLICABLE: policy does not permit this response/action class')
    if not response.proposal or response.proposal.action != 'REQUIRE_REVIEW' or response.proposal.target != response.candidate_id:
        raise ValueError('inconsistent review proposal')
    implementation_hash = implementation_hash or sha(Path(__file__).read_bytes())
    if implementation_hash not in (sha(Path(__file__).read_bytes()), LEGACY_REVIEW_IMPLEMENTATION):
        raise ValueError('unsupported authorization implementation revision')
    if implementation_hash == LEGACY_REVIEW_IMPLEMENTATION and policy.allowed_scope != SCOPE:
        raise ValueError('legacy revision permits review only')
    created_at, expires_at = valid_time(created_at), valid_time(expires_at)
    if not 0 < (expires_at - created_at).total_seconds() <= policy.maximum_lifetime_seconds:
        raise ValueError('request lifetime outside policy ceiling')
    body = dict(schema_version='authorization-request/1.0.0', response_decision_id=response_id,
        response_decision_sha256=sha(local_file(path, 4 * 1024 * 1024)),
        response_canonical_sha256=sha(encoded(response)), candidate_id=response.candidate_id,
        case_id=response.case_id, proposed_action_class=policy.permitted_action_classes[0],
        response_policy_id=response.response_policy_id, response_policy_version=response.response_policy_version,
        response_policy_sha256=response.response_policy_sha256,
        binding=dict(candidate_sha256=response.candidate_sha256, routing=response.routing_snapshot,
                     claims=response.claim_references, provenance=response.provenance, cases=response.case_references),
        authorization_policy_sha256=sha(policy_bytes),
        authorization_policy_snapshot_id=identity('authorization_policy', sha(policy_bytes)),
        requested_scope=policy.allowed_scope, created_at=created_at.isoformat(),
        expires_at_ceiling=expires_at.isoformat(), nonce=nonce, implementation_sha256=implementation_hash)
    return AuthorizationRequest.model_validate(dict(body, request_id=identity('authorization_request', body)))


def create_request(response_id, policy_bytes, store, *, clock=None, lifetime_seconds=None, nonce=None):
    policy = policy_from(policy_bytes)
    now = valid_time((clock or utcnow)())
    ttl = policy.maximum_lifetime_seconds if lifetime_seconds is None else lifetime_seconds
    if type(ttl) is not int or not 0 < ttl <= policy.maximum_lifetime_seconds:
        raise ValueError('invalid requested lifetime')
    request = request_body(response_id, policy_bytes, store, now, now + timedelta(seconds=ttl),
                           secrets.token_hex(16) if nonce is None else nonce)
    if len(encoded(request)) > 4 * 1024 * 1024:
        raise ValueError('request exceeds 4 MiB replay budget')
    root = store.root / 'authorization' / 'requests' / request.request_id
    root.mkdir(parents=True, exist_ok=True)
    for name, raw in [('request.json', encoded(request)), ('policy.json', policy_bytes),
                      ('response.json', local_file(response_path(store, response_id), 4 * 1024 * 1024))]:
        Store.immutable_write(root / name, raw)
    return root / 'request.json', request


def load_request(path, trusted_policy_bytes, store):
    path = Path(path)
    raw = local_file(path, 4 * 1024 * 1024)
    request = AuthorizationRequest.model_validate(strict_object(raw))
    if path.parent.name != request.request_id:
        raise ValueError('request identity/path mismatch')
    if local_file(path.parent / 'policy.json', 65536) != trusted_policy_bytes:
        raise ValueError('policy snapshot differs from explicit trusted policy')
    actual = request_body(request.response_decision_id, trusted_policy_bytes, store,
        request.created_at, request.expires_at_ceiling, request.nonce, implementation_hash=request.implementation_sha256)
    if actual != request or encoded(actual) != raw:
        raise ValueError('request replay mismatch')
    if local_file(path.parent / 'response.json', 4 * 1024 * 1024) != local_file(
            response_path(store, request.response_decision_id), 4 * 1024 * 1024):
        raise ValueError('response bytes changed')
    return request, raw


def check_signed(request, request_bytes, signed, signature_hex, policy_bytes, now):
    policy = policy_from(policy_bytes)
    signed = SignedAuthorization.model_validate(signed)
    for actual, expected in [(signed.request_id, request.request_id), (signed.request_sha256, sha(request_bytes)),
        (signed.response_decision_id, request.response_decision_id),
        (signed.response_decision_sha256, request.response_decision_sha256),
        (signed.authorization_policy_sha256, sha(policy_bytes)),
        (signed.approval_scope, request.requested_scope), (signed.proposed_action_class, request.proposed_action_class)]:
        if actual != expected:
            raise ValueError('signed response/request/policy/scope/action mismatch')
    approver = next((a for a in policy.trusted_approvers if a.approver_id == signed.approver_id), None)
    if approver is None or sha(bytes.fromhex(approver.public_key_hex)) != signed.public_key_sha256:
        raise ValueError('unknown or untrusted approver/key')
    if not re.fullmatch(r'[0-9a-f]{128}', signature_hex):
        raise ValueError('malformed Ed25519 signature')
    try:
        import cryptography
        version = tuple(int(v) for v in cryptography.__version__.split('.')[:2])
        if not (44, 0) <= version < (51, 0):
            raise ValueError('Ed25519 feature unavailable: supported cryptography range is >=44,<51')
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
    except ImportError as error:
        raise ValueError('Ed25519 feature unavailable: enable optional cryptography>=44,<51 dependency') from error
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(approver.public_key_hex)).verify(
            bytes.fromhex(signature_hex), signing_bytes(signed))
    except InvalidSignature as error:
        raise ValueError('invalid Ed25519 signature') from error
    issued, expires, now = valid_time(signed.issued_at), valid_time(signed.expires_at), valid_time(now)
    if not request.created_at <= issued < request.expires_at_ceiling:
        raise ValueError('issuance outside request window')
    if not 0 < (expires - issued).total_seconds() <= policy.maximum_lifetime_seconds or expires > request.expires_at_ceiling:
        raise ValueError('authorization expiration outside policy/request ceiling')
    if now < issued:
        raise ValueError('authorization not yet issued at verification time')
    state = 'EXPIRED' if now >= expires else 'AUTHORIZED' if signed.decision == 'APPROVE' else 'DENIED'
    return state, approver


def accept_signed(request_path, signed, signature_hex, trusted_policy_bytes, store, *, clock=None):
    request, raw = load_request(request_path, trusted_policy_bytes, store)
    signed = SignedAuthorization.model_validate(signed)
    now = valid_time((clock or utcnow)())
    state, approver = check_signed(request, raw, signed, signature_hex, trusted_policy_bytes, now)
    if state == 'EXPIRED':
        raise ValueError('EXPIRED: no new authorization accepted')
    body = dict(schema_version='authorization-decision/1.0.0', request_id=request.request_id,
        request_sha256=sha(raw), response_decision_id=request.response_decision_id,
        response_decision_sha256=request.response_decision_sha256,
        authorization_policy_sha256=sha(trusted_policy_bytes), signed=signed.model_dump(mode='json'),
        signature_hex=signature_hex, approver=approver.model_dump(mode='json'),
        authorization_state=state, enforcement_state='NOT_EXECUTED', verified_at=signed.issued_at,
        verification_metadata=dict(method='ED25519', scope=request.requested_scope, validity_reference='SIGNED_ISSUANCE_TIME',
                                   implementation_sha256=request.implementation_sha256),
        limitations=limitations_for(request.requested_scope))
    # Identity uses signed inputs, not the observation clock: repeat submission is idempotent.
    aid = identity('authorization', signed.model_dump(mode='json'), signature_hex)
    decision = AuthorizationDecision.model_validate(dict(body, authorization_id=aid))
    root = store.root / 'authorization' / 'decisions' / aid
    receipt = root / 'receipt.json'
    if receipt.exists():
        existing = AuthorizationDecision.model_validate(strict_object(local_file(receipt, 65536)))
        result = verify_authorization(receipt, trusted_policy_bytes, store, clock=lambda: now)
        if result.authorization_state not in ('AUTHORIZED', 'DENIED'):
            raise ValueError(result.reason)
        return receipt, existing
    root.mkdir(parents=True, exist_ok=True)
    for name, data in [('receipt.json', encoded(decision)), ('policy.json', trusted_policy_bytes),
                       ('signed.json', encoded(signed)), ('signature.hex', (signature_hex+'\n').encode())]:
        Store.immutable_write(root / name, data)
    return receipt, decision


def limitations_for(scope):
    if scope == SCOPE:
        return LIMITATIONS
    return [LIMITATIONS[0], 'This authorizes only a synthetic simulation marker, never a system action.', *LIMITATIONS[2:]]


def verify_authorization(receipt, trusted_policy_bytes, store, *, clock=None, historical_at=None):
    """Revalidate every binding immediately before a hypothetical future use."""
    mode = 'CURRENT' if historical_at is None else 'HISTORICAL'
    aid = None
    now = None
    try:
        now = valid_time((clock or utcnow)() if historical_at is None else historical_at)
        receipt = Path(receipt)
        decision = AuthorizationDecision.model_validate(strict_object(local_file(receipt, 65536)))
        if local_file(receipt, 65536) != encoded(decision):
            raise ValueError('authorization receipt bytes are not the immutable canonical bytes')
        aid = decision.authorization_id
        expected_id = identity('authorization', decision.signed.model_dump(mode='json'), decision.signature_hex)
        if aid != expected_id or receipt.parent.name != aid:
            raise ValueError('authorization identity mismatch')
        if local_file(receipt.parent / 'policy.json', 65536) != trusted_policy_bytes:
            raise ValueError('authorization policy snapshot changed')
        if local_file(receipt.parent / 'signed.json', 65536) != encoded(decision.signed):
            raise ValueError('signed payload changed')
        if local_file(receipt.parent / 'signature.hex', 256) != (decision.signature_hex+'\n').encode():
            raise ValueError('signature artifact changed')
        if not re.fullmatch(r'authorization_request_[0-9a-f]{64}', decision.request_id):
            raise ValueError('invalid request reference')
        request_path = store.root / 'authorization' / 'requests' / decision.request_id / 'request.json'
        request, raw = load_request(request_path, trusted_policy_bytes, store)
        issued_state, approver = check_signed(request, raw, decision.signed, decision.signature_hex,
                                             trusted_policy_bytes, decision.verified_at)
        if issued_state == 'EXPIRED':
            raise ValueError('receipt claimed verification after expiration')
        # Reconstruct all unsigned receipt metadata; never trust a persisted authorization_state.
        expected = dict(schema_version='authorization-decision/1.0.0', authorization_id=expected_id,
            request_id=request.request_id, request_sha256=sha(raw), response_decision_id=request.response_decision_id,
            response_decision_sha256=request.response_decision_sha256,
            authorization_policy_sha256=sha(trusted_policy_bytes), signed=decision.signed.model_dump(mode='json'),
            signature_hex=decision.signature_hex, approver=approver.model_dump(mode='json'),
            authorization_state=issued_state, enforcement_state='NOT_EXECUTED', verified_at=decision.signed.issued_at,
            verification_metadata=dict(method='ED25519', scope=request.requested_scope, validity_reference='SIGNED_ISSUANCE_TIME',
                                       implementation_sha256=request.implementation_sha256),
            limitations=limitations_for(request.requested_scope))
        if decision != AuthorizationDecision.model_validate(expected):
            raise ValueError('authorization receipt replay mismatch')
        state, _ = check_signed(request, raw, decision.signed, decision.signature_hex, trusted_policy_bytes, now)
        binding_kind = 'review' if decision.signed.approval_scope == SCOPE else 'simulation'
        reason = ('Valid signature and exact ' + binding_kind + ' bindings at evaluation time; no enforcement authorized.'
                  if state in ('AUTHORIZED', 'DENIED') else 'Authorization expired at evaluation time.')
        return VerificationResult(authorization_state=state, authorization_id=aid, evaluated_at=now, mode=mode, reason=reason)
    except (ValueError, OSError, KeyError, TypeError) as error:
        return VerificationResult(authorization_state='INVALID', authorization_id=aid,
                                  evaluated_at=now, mode=mode, reason=str(error))


def add_commands(commands):
    sub = commands.add_parser('authorization', help='signed review authorization only; no enforcement')
    nested = sub.add_subparsers(dest='authorization_command', required=True)
    request = nested.add_parser('request')
    request.add_argument('response_id')
    request.add_argument('--lifetime-seconds', type=int)
    request.add_argument('--nonce')
    for name in ('approve', 'deny'):
        parser = nested.add_parser(name)
        parser.add_argument('request', type=Path)
        parser.add_argument('--signed-payload', type=Path, required=True)
        parser.add_argument('--signature', type=Path, required=True)
    for name in ('show', 'explain', 'verify'):
        nested.add_parser(name).add_argument('authorization_id')
    replay = nested.add_parser('replay')
    replay.add_argument('receipt', type=Path)
    replay.add_argument('--historical-at', type=datetime.fromisoformat)
    for parser in nested.choices.values():
        parser.add_argument('--policy', type=Path, required=True, help='explicit trusted public-key policy')


def dispatch(args, store):
    policy_bytes = local_file(args.policy, 65536)
    command = args.authorization_command
    if command == 'request':
        try:
            receipt, request = create_request(args.response_id, policy_bytes, store,
                lifetime_seconds=args.lifetime_seconds, nonce=args.nonce)
        except AuthorizationNotApplicable as error:
            result = VerificationResult(authorization_state='NOT_APPLICABLE', evaluated_at=valid_time(utcnow()),
                                        mode='CURRENT', reason=str(error))
            print(json.dumps(dict(verification=result.model_dump(mode='json')), indent=2))
            return 1
        payload = dict(request=str(receipt), result=request.model_dump(mode='json'))
    elif command in ('approve', 'deny'):
        signed = SignedAuthorization.model_validate(strict_object(local_file(args.signed_payload, 65536)))
        if signed.decision != ('APPROVE' if command == 'approve' else 'DENY'):
            raise ValueError('signed decision differs from CLI command')
        signature = local_file(args.signature, 256).decode('ascii').strip()
        receipt, decision = accept_signed(args.request, signed, signature, policy_bytes, store)
        payload = dict(receipt=str(receipt), result=decision.model_dump(mode='json'))
    else:
        if command == 'replay':
            receipt = args.receipt
        else:
            if not re.fullmatch(r'authorization_[0-9a-f]{64}', args.authorization_id):
                raise ValueError('invalid authorization ID')
            receipt = store.root / 'authorization' / 'decisions' / args.authorization_id / 'receipt.json'
        result = verify_authorization(receipt, policy_bytes, store,
            historical_at=getattr(args, 'historical_at', None))
        payload = dict(receipt=str(receipt), verification=result.model_dump(mode='json'))
        if result.authorization_state in ('AUTHORIZED', 'DENIED', 'EXPIRED'):
            payload['artifact'] = strict_object(local_file(receipt, 65536))
        print(json.dumps(payload, indent=2))
        return 0 if result.authorization_state in ('AUTHORIZED', 'DENIED') else 1
    print(json.dumps(payload, indent=2))
    return 0
