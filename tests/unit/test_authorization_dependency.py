"""Dependency failure only: inert public inputs, no signer and no authorization claim."""
from datetime import datetime, timedelta, timezone
import builtins

import pytest
from evidence_first_soc.policy import authorization as auth


def test_missing_optional_crypto_fails_closed_without_uninstall(monkeypatch):
    now = datetime(2026, 10, 7, tzinfo=timezone.utc)
    policy = auth.AuthorizationPolicy(
        schema_version='development-authorization-policy/1.0.0',
        policy_id='TEST-ONLY.dependency-check', version='1', development=True,
        trusted_approvers=[auth.TrustedApprover(approver_id='TEST-ONLY', public_key_hex='00' * 32)],
        permitted_response_policy_ids=['TEST-ONLY.response'], permitted_action_classes=['REQUIRE_REVIEW'],
        allowed_scope=auth.SCOPE, maximum_lifetime_seconds=60)
    policy_bytes = auth.encoded(policy)
    request = auth.AuthorizationRequest(
        request_id='authorization_request_' + '01' * 32,
        response_decision_id='response_decision_' + '02' * 32,
        response_decision_sha256='03' * 32, response_canonical_sha256='03' * 32,
        candidate_id='candidate_' + '04' * 32, case_id=None, proposed_action_class='REQUIRE_REVIEW',
        response_policy_id='TEST-ONLY.response', response_policy_version='1', response_policy_sha256='05' * 32,
        binding={}, authorization_policy_sha256=auth.sha(policy_bytes), authorization_policy_snapshot_id='TEST-ONLY',
        requested_scope=auth.SCOPE, created_at=now, expires_at_ceiling=now + timedelta(seconds=60),
        nonce='06' * 16, implementation_sha256='07' * 32)
    request_bytes = auth.encoded(request)
    signed = auth.SignedAuthorization(
        request_id=request.request_id, request_sha256=auth.sha(request_bytes),
        response_decision_id=request.response_decision_id, response_decision_sha256=request.response_decision_sha256,
        authorization_policy_sha256=auth.sha(policy_bytes), approver_id='TEST-ONLY',
        public_key_sha256=auth.sha(bytes(32)), decision='APPROVE', approval_scope=auth.SCOPE,
        proposed_action_class='REQUIRE_REVIEW', issued_at=now, expires_at=now + timedelta(seconds=30))
    real_import = builtins.__import__

    def unavailable(name, *args, **kwargs):
        if name == 'cryptography' or name.startswith('cryptography.'):
            raise ImportError('TEST-ONLY controlled dependency failure')
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, '__import__', unavailable)
    # Zero signature/public bytes are inert placeholders, never a valid approval.
    with pytest.raises(ValueError, match='Ed25519 feature unavailable'):
        auth.check_signed(request, request_bytes, signed, '00' * 64, policy_bytes, now)
