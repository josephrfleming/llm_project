"""Single-attempt Mistral HTTP transport with pre-send custody and fail-closed gates.

No CLI launches inference. Preflight manifest is blocked for input feasibility.
Only environment credentials; no SDK, redirects, retries, tools or follow-up calls.
"""
import fcntl
import http.client
import json
import os
import socket
import time
from datetime import datetime, timezone
from decimal import Decimal
from hashlib import sha256
from pathlib import Path

from evidence_first_soc.model_eval.contracts import Proposal, VERSION
from evidence_first_soc.model_eval.packet import canonical, Packet
from evidence_first_soc.model_eval.validation import validate
from .preflight import OUT, ROOT, MODEL, PROVIDER, CONFIG, file_hash, verify_phase4a

STATES = ('VALID', 'SCHEMA_INVALID', 'REFUSAL', 'TRUNCATED', 'TIMEOUT',
          'PROVIDER_ERROR', 'OTHER_TECHNICAL_FAILURE')
PER_ATTEMPT_USD = Decimal('0.0021')


def _write_once(path, payload):
    with path.open('xb') as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())


def _exchange(body):
    """One POST of the preserved bytes. Never include headers in custody/logs."""
    key = os.environ.get('MISTRAL_API_KEY')
    if not key or '\n' in key or '\r' in key:
        raise PermissionError('MISTRAL_API_KEY missing or invalid')
    conn = http.client.HTTPSConnection('api.mistral.ai', timeout=120)
    try:
        conn.request('POST', '/v1/chat/completions', body=body,
                     headers={'Content-Type': 'application/json', 'Accept': 'application/json',
                              'Authorization': 'Bearer '+key})
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def classify(status, response, packet):
    """Delivery validity is separate from claim grounding and usefulness."""
    if status != 200:
        return 'PROVIDER_ERROR', {}, None
    try:
        body = json.loads(response)
        usage = body.get('usage') or {}
        if not isinstance(usage, dict):
            usage = {}
        choices = body['choices']
        if len(choices) != 1 or body.get('model') != MODEL:
            return 'OTHER_TECHNICAL_FAILURE', usage, None
        choice = choices[0]
        message = choice['message']
        if choice['finish_reason'] in ('length', 'model_length'):
            return 'TRUNCATED', usage, None
        if message.get('refusal') or choice['finish_reason'] in ('content_filter', 'refusal'):
            return 'REFUSAL', usage, None
        if message.get('tool_calls') or choice['finish_reason'] != 'stop':
            return 'OTHER_TECHNICAL_FAILURE', usage, None
        proposal = Proposal.model_validate_json(message['content'])
        # Identity validation; unsupported grounded predicates still count as delivered.
        validate(proposal, packet)
        return 'VALID', usage, proposal.model_dump(mode='json')
    except (ValueError, TypeError, KeyError, IndexError, AttributeError):
        return 'SCHEMA_INVALID', {}, None


def _deliver(path, attempt, request_bytes, packet, manifest_sha256):
    """Caller holds the ledger lock and has reserved the slot and full cost."""
    started = datetime.now(timezone.utc).isoformat()
    record = dict(**attempt, manifest_sha256=manifest_sha256, provider=PROVIDER, model=MODEL,
                  model_configuration=json.loads(request_bytes), task_specification_version=VERSION,
                  schema_version=VERSION, request_timestamp=started,
                  delivery_state='OTHER_TECHNICAL_FAILURE', response_sha256=None,
                  usage_metadata={}, delivery_ambiguous=True)
    # Durable fallback covers process death even after a request may have reached provider.
    _write_once(path/'request.bin', request_bytes)
    _write_once(path/'reservation.json', canonical({**record, 'reserved_usd': str(PER_ATTEMPT_USD)}))
    begin = time.monotonic()
    response = None
    try:
        status, response = _exchange(request_bytes)
        if type(response) is not bytes:
            raise TypeError('transport must return bytes')
        # A provider should never receive/echo credentials into its response body.
        # If it nevertheless does, prioritize secret exclusion and stop the run.
        key = os.environ.get('MISTRAL_API_KEY', '')
        if key and key.encode() in response:
            record['custody_exception'] = 'credential_echo_response_not_persisted'
            record['halt_run'] = True
            response = None
        else:
            _write_once(path/'response.bin', response)
            state, usage, _ = classify(status, response, packet)
            record.update(delivery_state=state, response_sha256=sha256(response).hexdigest(),
                          usage_metadata=usage, http_status=status, delivery_ambiguous=False)
    except (TimeoutError, socket.timeout):
        record['delivery_state'] = 'TIMEOUT'
    except Exception:
        # Do not persist exception messages, which may contain secrets/provider data.
        record['delivery_state'] = 'OTHER_TECHNICAL_FAILURE'
    record['response_timestamp'] = datetime.now(timezone.utc).isoformat()
    record['latency_seconds'] = time.monotonic()-begin
    usage = record['usage_metadata']
    inp, out = usage.get('prompt_tokens'), usage.get('completion_tokens')
    if type(inp) is int and type(out) is int and inp >= 0 and out >= 0:
        record['provider_cost_usd'] = str(Decimal(inp+out)*Decimal('0.15')/Decimal(1000000))
        if inp > 12000 or out > 2000:
            record['halt_run'] = True
    else:
        record['provider_cost_usd'] = None
    _write_once(path/'record.json', canonical(record))
    return record


def _verify_authorization(manifest, manifest_hash, authorization, pricing_attestation):
    expected = dict(MODEL=MODEL, PROVIDER=PROVIDER, ATTEMPT_CEILING=12,
                    DOLLAR_CEILING_USD='1.00', MANIFEST_SHA256=manifest_hash, AUTHORIZED='YES')
    if authorization != expected:
        raise PermissionError('PHASE_4B_LIVE_AUTHORIZATION = NOT_YET_GRANTED')
    if (manifest['attempt_ceiling'], manifest['dollar_ceiling_usd'], manifest['max_input_tokens'],
            manifest['max_output_tokens']) != (12, '1.00', 12000, 2000):
        raise ValueError('budget/configuration mismatch')
    if manifest['model_configuration'] != CONFIG or manifest['model'] != MODEL or manifest['provider'] != PROVIDER:
        raise ValueError('model configuration changed')
    expected_rate = dict(manifest_sha256=manifest_hash, checked_date=datetime.now(timezone.utc).date().isoformat(),
                         input_usd_per_million='0.15', output_usd_per_million='0.15',
                         source='https://docs.mistral.ai/inference/pricing')
    if pricing_attestation != expected_rate:
        raise PermissionError('same-day public pricing recheck required')
    # This v1 is deliberately unlaunchable, even with a later YES authorization.
    if not manifest['tokenization']['all_attempts_fit'] or not manifest['tokenization']['total_input_bound_certified']:
        raise PermissionError('BLOCKED_INPUT_CEILING: new design/manifest/authorization required')


def execute_attempt(attempt_id, authorization, pricing_attestation):
    """Future authorization-bound entry point; permanently blocked by this v1 manifest."""
    verify_phase4a()
    data = (OUT/'manifest.json').read_bytes()
    manifest_hash = sha256(data).hexdigest()
    if (OUT/'manifest.sha256').read_text().strip() != manifest_hash:
        raise ValueError('manifest hash mismatch')
    manifest = json.loads(data)
    if canonical(manifest) != data:
        raise ValueError('noncanonical manifest')
    _verify_authorization(manifest, manifest_hash, authorization, pricing_attestation)
    for name, expected in manifest['implementation_hashes'].items():
        if file_hash(name) != expected:
            raise ValueError('implementation changed')
    for name, expected in manifest['artifact_hashes'].items():
        if file_hash(OUT/name) != expected:
            raise ValueError('frozen artifact changed')
    attempts = manifest['attempts']
    if len(attempts) != 12 or len({x['attempt_id'] for x in attempts}) != 12:
        raise ValueError('assignment mismatch')
    attempt = next((x for x in attempts if x['attempt_id'] == attempt_id), None)
    if attempt is None:
        raise ValueError('unassigned attempt')
    run = ROOT/'experiments/phase4b/live'/manifest['experiment_id']
    run.mkdir(parents=True, exist_ok=True)
    with (run/'ledger.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        existing = sorted(p for p in run.iterdir() if p.name != 'ledger.lock')
        if any(not p.is_dir() or p.name not in {a['attempt_id'] for a in attempts} for p in existing):
            raise ValueError('unknown custody entry')
        # Reserve maximum cost forever, including failures and ambiguous delivery.
        if len(existing) >= 12 or (len(existing)+1)*PER_ATTEMPT_USD > Decimal('1.00'):
            raise PermissionError('attempt/dollar ceiling')
        if attempt_id != attempts[len(existing)]['attempt_id']:
            raise PermissionError('no retries, replacements, or reordered selection')
        states = []
        for previous in existing:
            if not (previous/'record.json').exists():
                raise PermissionError('incomplete prior attempt; stop for review, no retry')
            record = json.loads((previous/'record.json').read_bytes())
            if record.get('halt_run'):
                raise PermissionError('prior custody/budget violation')
            states.append(record['delivery_state'])
        if sum(s in ('TIMEOUT', 'PROVIDER_ERROR', 'OTHER_TECHNICAL_FAILURE') for s in states) > 2:
            raise PermissionError('Phase-4A infrastructure stop rule')
        case = next(c for c in manifest['cases'] if c['case_id'] == attempt['case_id'])
        packet = Packet.model_validate_json((OUT/case['packet_path']).read_bytes())
        request_bytes = (OUT/attempt['request_path']).read_bytes()
        if sha256(request_bytes).hexdigest() != attempt['request_sha256']:
            raise ValueError('request mismatch')
        path = run/attempt_id
        path.mkdir()  # atomic, persistent slot reservation before any possible delivery
        return _deliver(path, attempt, request_bytes, packet, manifest_hash)
