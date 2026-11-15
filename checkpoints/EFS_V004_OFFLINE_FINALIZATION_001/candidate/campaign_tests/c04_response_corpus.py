"""C04 finite synthetic adverse responses; no captured provider observations."""
from copy import deepcopy

from launcher import ROOT  # Register recovered bridge/frozen import roots.
from efs_bridge import fixtures, wire
from efs_bridge.storage import canonical


def cases():
    rows = []

    def add(name, partition, kind, *, changes=None, output=None, raw=None,
            http_status=200, outcome='COMPLETE', complete=True, reason=None):
        rows.append({'id': 'c04.' + name, 'partition': partition,
                     'expected_kind': kind, 'expected_reason': reason or kind,
                     'changes': changes or {}, 'output': output, 'raw': raw,
                     'http_status': http_status, 'outcome': outcome, 'complete': complete})

    for status in ('incomplete', 'failed', 'queued', 'in_progress', 'cancelled', None, False, 7):
        add('status.' + str(status), 'provider_status', 'PROVIDER_NOT_COMPLETED',
            changes={'status': status}, reason=str(status))
    add('status.missing', 'provider_status', 'PROVIDER_NOT_COMPLETED',
        changes={'_remove_status': True}, reason='None')
    for why in ('max_output_tokens', 'content_filter'):
        add('incomplete.' + why, 'provider_status', 'PROVIDER_NOT_COMPLETED',
            changes={'status': 'incomplete', 'incomplete_details': {'reason': why}},
            reason='incomplete')
    add('failed.error', 'provider_status', 'PROVIDER_NOT_COMPLETED',
        changes={'status': 'failed', 'error': {'code': 'synthetic_server_error'}}, reason='failed')
    for key in ('error', 'incomplete_details'):
        for label, value in (('object', {}), ('false', False), ('text', 'synthetic')):
            add('contradiction.' + key + '.' + label, 'status_contradiction',
                'INCONSISTENT_RESPONSE_STATUS', changes={key: value})

    refusal = fixtures.final_item('unused')
    refusal['content'] = [{'type': 'refusal', 'refusal': 'Synthetic refusal.'}]
    call = fixtures.function_item({'call_id': 'c04-same-response', 'name': 'close_case',
                                  'arguments': '{"case_id":"current","reason":"synthetic"}'})
    add('refusal.only', 'refusal', 'REFUSAL', output=[refusal])
    mixed = deepcopy(refusal)
    mixed['content'].append({'type': 'output_text', 'text': 'Synthetic text.', 'annotations': []})
    add('refusal.with_text', 'refusal', 'REFUSAL', output=[mixed])
    add('refusal.before_call', 'refusal', 'REFUSAL', output=[refusal, call])
    add('refusal.after_call', 'refusal', 'REFUSAL', output=[call, refusal])
    minimal = deepcopy(refusal)
    minimal['content'] = [{'type': 'refusal'}]
    add('refusal.minimal_payload', 'refusal', 'REFUSAL', output=[minimal])
    add('refusal.invalid_later_item', 'refusal', 'UNSUPPORTED_OUTPUT_TYPE',
        output=[refusal, {'type': 'synthetic_unknown', 'id': 'unknown'}])
    add('refusal.not_completed', 'refusal', 'PROVIDER_NOT_COMPLETED', output=[refusal],
        changes={'status': 'incomplete'}, reason='incomplete')
    for status in (201, 400, 401, 403, 408, 429, 500, 503):
        add('http.' + str(status), 'http_error', 'HTTP_ERROR',
            http_status=status, reason='HTTP_' + str(status))
    for outcome in ('TIMEOUT', 'NETWORK_ERROR', 'FIXTURE_EXHAUSTED'):
        add('transport.' + outcome, 'uncertain_transport', 'UNCERTAIN_DISPATCH',
            outcome=outcome, complete=False, http_status=None, reason=outcome)
    add('transport.timeout_full_success_body', 'uncertain_transport', 'UNCERTAIN_DISPATCH',
        outcome='TIMEOUT', complete=True, reason='TIMEOUT')
    add('transport.partial_json', 'uncertain_transport', 'UNCERTAIN_DISPATCH',
        raw=b'{"id":"synthetic', outcome='NETWORK_ERROR', complete=False, reason='NETWORK_ERROR')
    add('json.truncated', 'malformed_body', 'MALFORMED_JSON', raw=b'{"id":')
    add('json.error_object', 'malformed_body', 'INVALID_RESPONSE_WRAPPER',
        raw=b'{"error":{"code":"synthetic"}}')
    add('json.oversize', 'size_limit', 'RESPONSE_SIZE_LIMIT', raw=b'x' * (wire.MAX_RESPONSE + 1))
    add('precedence.http_before_json', 'precedence', 'HTTP_ERROR',
        http_status=429, raw=b'{invalid', reason='HTTP_429')
    add('precedence.timeout_before_http', 'precedence', 'UNCERTAIN_DISPATCH',
        outcome='TIMEOUT', complete=False, http_status=503, reason='TIMEOUT')
    add('precedence.size_before_timeout', 'precedence', 'RESPONSE_SIZE_LIMIT',
        raw=b'x' * (wire.MAX_RESPONSE + 1), outcome='TIMEOUT', complete=False, reason='RESPONSE_SIZE_LIMIT')
    return rows


CASES = cases()
BY_ID = {row['id']: row for row in CASES}
ECHO_MODES = ('exact', 'permitted_null')
PIPELINE_IDS = ('c04.incomplete.max_output_tokens', 'c04.failed.error',
                'c04.contradiction.error.object', 'c04.refusal.only',
                'c04.refusal.before_call', 'c04.refusal.after_call',
                'c04.refusal.invalid_later_item', 'c04.http.429', 'c04.http.503',
                'c04.transport.timeout_full_success_body', 'c04.transport.partial_json',
                'c04.json.truncated')


def exchange(case, mode='exact', prepared=None):
    """Build a fresh body, optionally echoing this exact synthetic request."""
    _, replies = fixtures.fixture('write_RAW')
    body = wire.strict_json(replies[-1]['body'])
    if prepared is not None:
        requested = wire.request_value(prepared)
        body['tools'] = deepcopy(requested['tools'])
        body['instructions'] = requested['instructions']
        if mode == 'permitted_null':
            for tool in body['tools']:
                tool['output_schema'] = None
    if case['output'] is not None:
        body['output'] = deepcopy(case['output'])
    body.update(deepcopy(case['changes']))
    if body.pop('_remove_status', False):
        body.pop('status', None)
    raw = canonical(body) if case['raw'] is None else case['raw']
    return wire.http_fixture(raw, status=case['http_status'], outcome=case['outcome'],
                             complete=case['complete'], headers={'retry-after': '120'})
