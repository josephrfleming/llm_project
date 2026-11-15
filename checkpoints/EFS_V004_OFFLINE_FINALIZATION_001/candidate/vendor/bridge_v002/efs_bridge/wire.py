"""Documented Responses subset, with lossless raw retention and explicit refusals.

This module is a pure mapper. Live execution remains disabled in V002.
"""
import base64
from copy import deepcopy
import hashlib
import json
from .storage import canonical, digest
from .accounting import assess_usage, default_policy, _zero_extension
from efs_integration.common import json_bytes

MAX_RESPONSE = 256 * 1024
MAX_REQUEST = 512 * 1024
MODEL = 'gpt-5.4-mini-2026-03-17'
ENDPOINT = 'https://api.openai.com/v1/responses'
HEADER_ALLOWLIST = frozenset(('content-type', 'x-request-id', 'openai-processing-ms',
                             'openai-version', 'retry-after'))


def require(condition, code):
    if not condition:
        raise ValueError(code)


def strict_json(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            require(key not in value, 'DUPLICATE_JSON_KEY')
            value[key] = item
        return value
    def constant(_):
        raise ValueError('NONFINITE_JSON')
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=pairs, parse_constant=constant)
    canonical(value)  # Also rejects exponent overflow and unpaired Unicode surrogates.
    return value


def initial_history(interface):
    return [{'role': 'user', 'content': json_bytes(interface['task']).decode('ascii')}]


def prepare(interface, history, client_request_id=None):
    value = {'model': MODEL, 'instructions': interface['instructions'],
             'tools': [{**deepcopy(t), 'strict': False} for t in interface['tools']],
             'input': deepcopy(history), 'max_output_tokens': 2048,
             'store': False, 'stream': False, 'background': False,
             'parallel_tool_calls': False, 'truncation': 'disabled',
             'service_tier': 'default', 'reasoning': {'effort': 'none'},
             'include': ['reasoning.encrypted_content'], 'tool_choice': 'auto',
             'text': {'format': {'type': 'text'}}}
    raw = canonical(value)
    require(len(raw) <= MAX_REQUEST, 'REQUEST_SIZE_LIMIT')
    result = {'method': 'POST', 'url': ENDPOINT, 'content_type': 'application/json',
            'body_base64': base64.b64encode(raw).decode('ascii'),
            'body_sha256': hashlib.sha256(raw).hexdigest(), 'body_bytes': len(raw)}
    if client_request_id is not None:
        require(type(client_request_id) is str and 1 <= len(client_request_id) <= 512 and
                all(33 <= ord(c) <= 126 for c in client_request_id), 'CLIENT_REQUEST_ID')
        result['client_request_id'] = client_request_id
    return result


def assess_response_usage(value, policy):
    """Token estimate plus explicit hosted-tool billing assumptions.

The request scope contains local functions only. Omitted tool_usage is not
independent proof of zero hosted charges. Reported nonzero/unknown components
close admission; no hosted-tool rate is silently applied as zero.
"""
    result = assess_usage(value.get('usage'), policy)
    result['billing_reconciliation'] = 'NOT_AN_INVOICE_OR_COMPLETE_BILLING_AUDIT'
    if 'tool_usage' not in value:
        result['hosted_tool_usage_status'] = 'ASSUMED_NONE_FROM_PINNED_LOCAL_FUNCTION_SCOPE'
    elif type(value['tool_usage']) is dict and _zero_extension(value['tool_usage']):
        result['hosted_tool_usage_status'] = 'REPORTED_ZERO_COMPONENTS'
    else:
        result['hosted_tool_usage_status'] = 'NONZERO_OR_UNKNOWN_UNSUPPORTED_COMPONENT'
        if result['status'] != 'BOUND_VIOLATION':
            result['status'] = 'UNCERTAIN'
            result['reason'] = 'UNSUPPORTED_HOSTED_TOOL_ACCOUNTING'
        result['estimated_token_charge_usd'] = result.get('estimated_charge_usd')
        result['estimated_charge_usd'] = None
    return result


def request_value(prepared):
    raw = base64.b64decode(prepared['body_base64'], validate=True)
    require(len(raw) == prepared['body_bytes'] and
            hashlib.sha256(raw).hexdigest() == prepared['body_sha256'], 'REQUEST_BYTES_PIN')
    return strict_json(raw)


def http_fixture(raw=b'', *, status=200, outcome='COMPLETE', complete=True, headers=None):
    require(type(raw) is bytes, 'HTTP_BYTES_REQUIRED')
    return {'body': raw, 'http_status': status, 'transport_outcome': outcome,
            'body_complete': complete, 'headers': {} if headers is None else headers}


def retain_exchange(exchange):
    require(type(exchange) is dict and set(exchange) ==
            {'body', 'http_status', 'transport_outcome', 'body_complete', 'headers'}, 'HTTP_EXCHANGE_KEYS')
    raw, status = exchange['body'], exchange['http_status']
    require(type(raw) is bytes, 'HTTP_BYTES_REQUIRED')
    require(status is None or type(status) is int and 100 <= status <= 599, 'HTTP_STATUS')
    require(exchange['transport_outcome'] in ('COMPLETE', 'TIMEOUT', 'NETWORK_ERROR', 'FIXTURE_EXHAUSTED'),
            'TRANSPORT_OUTCOME')
    require(type(exchange['body_complete']) is bool, 'BODY_COMPLETENESS')
    require(exchange['transport_outcome'] != 'COMPLETE' or status is not None and exchange['body_complete'],
            'INCONSISTENT_HTTP_COMPLETION')
    require(type(exchange['headers']) is dict, 'HTTP_HEADERS')
    kept = {}
    for key, value in exchange['headers'].items():
        require(type(key) is str and type(value) is str, 'HTTP_HEADER_TYPES')
        if key.lower() in HEADER_ALLOWLIST:
            require(key.lower() not in kept and len(value) <= 2048, 'HTTP_HEADER_LIMIT')
            kept[key.lower()] = value
    bounded = raw[:MAX_RESPONSE]
    return {'http_status': status, 'transport_outcome': exchange['transport_outcome'],
            'body_complete': exchange['body_complete'], 'headers': kept,
            'body_base64': base64.b64encode(bounded).decode('ascii'),
            'retained_bytes': len(bounded), 'observed_bytes': len(raw),
            'truncated': len(raw) > MAX_RESPONSE,
            'body_sha256': hashlib.sha256(bounded).hexdigest()}


def validate_retained(exchange):
    require(type(exchange) is dict and set(exchange) == {'http_status', 'transport_outcome',
        'body_complete', 'headers', 'body_base64', 'retained_bytes', 'observed_bytes',
        'truncated', 'body_sha256'}, 'RETAINED_HTTP_KEYS')
    raw = base64.b64decode(exchange['body_base64'], validate=True)
    require(type(exchange['observed_bytes']) is int and exchange['observed_bytes'] >= 0 and
            type(exchange['retained_bytes']) is int and len(raw) == exchange['retained_bytes'] and
            len(raw) == min(exchange['observed_bytes'], MAX_RESPONSE) and
            type(exchange['truncated']) is bool and
            exchange['truncated'] is (exchange['observed_bytes'] > len(raw)) and
            exchange['body_sha256'] == hashlib.sha256(raw).hexdigest(), 'HTTP_EVIDENCE_BINDING')
    rebuilt = retain_exchange(http_fixture(raw, status=exchange['http_status'],
        outcome=exchange['transport_outcome'], complete=exchange['body_complete'], headers=exchange['headers']))
    require(rebuilt['headers'] == exchange['headers'], 'UNSAFE_RETAINED_HEADERS')
    return raw


def _tools_echo_equal(returned, requested):
    """Exact equality except an added, top-level function output_schema=null.

    This one-way allowance applies only when the request omitted the field.
    Work on shallow comparison copies: never rewrite retained JSON, tool input
    schemas, the original request, or the provider output. Other differences,
    including tool count/order and unknown fields, still fail exact comparison.
    """
    if canonical(returned) == canonical(requested):
        return True
    if (type(returned) is not list or type(requested) is not list or
            len(returned) != len(requested)):
        return False
    compared = []
    for actual, expected in zip(returned, requested):
        if type(actual) is not dict or type(expected) is not dict:
            return False
        comparison = dict(actual)
        if (actual.get('type') == expected.get('type') == 'function' and
                'output_schema' not in expected and
                'output_schema' in actual and actual['output_schema'] is None):
            del comparison['output_schema']
        compared.append(comparison)
    return canonical(compared) == canonical(requested)


def classify(exchange, policy=None, prepared=None):
    policy = default_policy() if policy is None else policy
    raw = validate_retained(exchange)
    result = {'kind': 'UNCLASSIFIED', 'reason': None, 'call_indices': [], 'final_index': None,
              'usage': assess_usage(None, policy), 'output_sha256': None}
    value = None
    def finish(kind, reason=None):
        result['kind'], result['reason'] = kind, reason or kind
        return result, value
    if exchange['truncated']:
        return finish('RESPONSE_SIZE_LIMIT')
    if exchange['transport_outcome'] != 'COMPLETE' or not exchange['body_complete']:
        return finish('UNCERTAIN_DISPATCH', exchange['transport_outcome'])
    if exchange['http_status'] != 200:
        return finish('HTTP_ERROR', 'HTTP_' + str(exchange['http_status']))
    try:
        value = strict_json(raw)
    except (ValueError, UnicodeError, RecursionError):
        return finish('MALFORMED_JSON')
    if type(value) is not dict or value.get('object') != 'response' or not _string(value.get('id'), 256):
        return finish('INVALID_RESPONSE_WRAPPER')
    if value.get('model') != MODEL:
        return finish('MODEL_MISMATCH')
    if value.get('service_tier') != 'default':
        return finish('SERVICE_TIER_UNVERIFIED')
    result['usage'] = assess_response_usage(value, policy)
    pinned = {'max_output_tokens': 2048, 'store': False, 'stream': False, 'background': False,
              'parallel_tool_calls': False, 'truncation': 'disabled', 'tool_choice': 'auto'}
    if prepared is not None:
        requested = request_value(prepared)
        pinned.update({key: requested[key] for key in ('tools','instructions')})
    for key, expected in pinned.items():
        if key not in value:
            continue
        matches = (_tools_echo_equal(value[key], expected) if key == 'tools'
                   else canonical(value[key]) == canonical(expected))
        if not matches:
            return finish('RETURNED_SETTINGS_MISMATCH', key)
    for outer, key, expected in (('reasoning','effort','none'), ('text','format',{'type':'text'})):
        if outer in value and (type(value[outer]) is not dict or key not in value[outer] or
                              canonical(value[outer][key]) != canonical(expected)):
            return finish('RETURNED_SETTINGS_MISMATCH', outer + '.' + key)
    if value.get('status') != 'completed':
        return finish('PROVIDER_NOT_COMPLETED', str(value.get('status'))[:80])
    if value.get('error') is not None or value.get('incomplete_details') is not None:
        return finish('INCONSISTENT_RESPONSE_STATUS')
    output = value.get('output')
    if type(output) is not list or not 1 <= len(output) <= 64:
        return finish('INVALID_OUTPUT_LIST')
    result['output_sha256'] = digest(output)
    calls, messages, ids = [], [], set()
    refusal = False
    for index, item in enumerate(output):
        if type(item) is not dict or not _string(item.get('id'), 256):
            return finish('INVALID_OUTPUT_ITEM')
        if item['id'] in ids:
            return finish('DUPLICATE_OUTPUT_ITEM_ID')
        ids.add(item['id'])
        kind = item.get('type')
        if kind == 'function_call':
            if (set(item) != {'type', 'id', 'call_id', 'name', 'arguments', 'status'} or
                item['status'] != 'completed' or not _string(item['call_id'], 256) or
                not _string(item['name'], 80) or type(item['arguments']) is not str or
                len(item['arguments'].encode('utf-8')) > 33792):
                return finish('UNSUPPORTED_CALL_ENVELOPE')
            calls.append(index)
        elif kind == 'message':
            if (not {'type','id','status','role','content'} <= set(item) <=
                {'type','id','status','role','content','phase'} or
                item['status'] != 'completed' or item['role'] != 'assistant' or
                type(item['content']) is not list or not item['content']):
                return finish('UNSUPPORTED_MESSAGE_ENVELOPE')
            if item.get('phase') not in (None, 'final_answer', 'commentary'):
                return finish('UNSUPPORTED_MESSAGE_PHASE')
            for block in item['content']:
                if type(block) is not dict:
                    return finish('UNSUPPORTED_CONTENT_BLOCK')
                if block.get('type') == 'refusal':
                    refusal = True
                elif (block.get('type') != 'output_text' or
                      not {'type','text','annotations'} <= set(block) <=
                          {'type','text','annotations','logprobs'} or
                      type(block['text']) is not str or type(block['annotations']) is not list):
                    return finish('UNSUPPORTED_CONTENT_BLOCK')
            messages.append(index)
        elif kind == 'reasoning':
            if (not {'type','id','summary'} <= set(item) <=
                {'type','id','summary','content','encrypted_content','status'} or
                type(item['summary']) is not list or
                ('encrypted_content' in item and item['encrypted_content'] is not None and
                 type(item['encrypted_content']) is not str) or
                item.get('status') not in (None, 'completed')):
                return finish('UNSUPPORTED_REASONING_ITEM')
            for key, expected_type in (('summary', 'summary_text'), ('content', 'reasoning_text')):
                if key not in item:
                    continue
                if type(item[key]) is not list or any(
                    type(part) is not dict or set(part) != {'type','text'} or
                    part['type'] != expected_type or type(part['text']) is not str for part in item[key]):
                    return finish('UNSUPPORTED_REASONING_ITEM')
        else:
            return finish('UNSUPPORTED_OUTPUT_TYPE')
    if refusal:
        return finish('REFUSAL')
    if calls and messages:
        return finish('AMBIGUOUS_OUTPUT', 'MESSAGE_WITH_CALLS')
    if calls:
        result['call_indices'] = calls
        return finish('TOOLS')
    if len(messages) != 1:
        return finish('AMBIGUOUS_OUTPUT', 'FINAL_MESSAGE_COUNT')
    item = output[messages[0]]
    if item.get('phase') == 'commentary':
        return finish('COMMENTARY_WITHOUT_FINAL')
    if len(item['content']) != 1 or item['content'][0].get('type') != 'output_text':
        return finish('AMBIGUOUS_OUTPUT', 'FINAL_BLOCK_COUNT')
    if len(item['content'][0]['text'].encode('utf-8')) > 65536:
        return finish('FINAL_SIZE_LIMIT')
    result['final_index'] = messages[0]
    return finish('FINAL')


def _string(value, maximum):
    return type(value) is str and 0 < len(value) <= maximum


def call_at(value, index):
    item = value['output'][index]
    return {key: item[key] for key in ('call_id', 'name', 'arguments')}


def history_after(history, value, receipts):
    result = deepcopy(history) + deepcopy(value['output'])
    for receipt in receipts:
        output = receipt['result'] if receipt['error'] is None else {'error': receipt['error']}
        result.append({'type': 'function_call_output', 'call_id': receipt['call_id'],
                       'output': json_bytes(output).decode('ascii')})
    return result


class LiteralHTTPTransport:
    """Authored in-memory HTTP exchanges; intentionally cannot dispatch a request."""
    def __init__(self, exchanges):
        require(type(exchanges) is list and len(exchanges) <= 48, 'FIXTURE_EXCHANGE_LIMIT')
        self.exchanges = deepcopy(exchanges)
        self.requests = []
        for exchange in self.exchanges:
            retain_exchange(exchange)

    def exchange(self, prepared, remaining_ns):
        require(type(remaining_ns) is int and remaining_ns > 0, 'EXPIRED_HTTP_BUDGET')
        self.requests.append({'request': deepcopy(prepared), 'remaining_ns': remaining_ns})
        if not self.exchanges:
            return http_fixture(status=None, outcome='FIXTURE_EXHAUSTED', complete=False)
        return self.exchanges.pop(0)
