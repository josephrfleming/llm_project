"""Narrow authored provider-shaped dialect, not a claim of API conformance."""
import re
from efs_integration.common import require, clone, json_bytes, load_json
MAX_RESPONSE = 256 * 1024
MAX_REQUEST = 512 * 1024

def request(interface, history):
    value = {'model': 'synthetic-pinned-model', 'instructions': interface['instructions'],
             'tools': [{**clone(t), 'strict': False} for t in interface['tools']],
             'input': clone(history), 'max_output_tokens': 2048, 'store': False,
             'parallel_tool_calls': False, 'truncation': 'disabled'}
    json_bytes(value, MAX_REQUEST)
    return value

def response(raw):
    value = load_json(raw, MAX_RESPONSE)
    require(type(value) is dict and {'id','output'} <= set(value) <= {'id', 'output', 'usage'}, 'RESPONSE_KEYS')
    require(type(value['id']) is str and re.fullmatch(r'[A-Za-z0-9_.-]{1,80}', value['id']), 'RESPONSE_ID')
    output = value['output']
    require(type(output) is list and 1 <= len(output) <= 8, 'RESPONSE_OUTPUT')
    kinds = []
    for item in output:
        require(type(item) is dict, 'OUTPUT_ITEM')
        kind = item.get('type'); kinds.append(kind)
        if kind == 'function_call':
            require(set(item) == {'type', 'call_id', 'name', 'arguments'}, 'WIRE_CALL_KEYS')
            require(type(item['call_id']) is str and re.fullmatch(r'[A-Za-z0-9_.-]{1,80}', item['call_id']), 'WIRE_CALL_ID')
            require(type(item['name']) is str and len(item['name']) <= 80 and type(item['arguments']) is str, 'WIRE_CALL_FIELDS')
            require(len(item['arguments'].encode('utf-8')) <= 33792, 'WIRE_ARGUMENT_SIZE')
        elif kind == 'message':
            require(set(item) == {'type', 'text'} and type(item['text']) is str, 'WIRE_MESSAGE')
            require(len(item['text'].encode('utf-8')) <= 65536, 'WIRE_TEXT_SIZE')
        else:
            require(False, 'UNKNOWN_OUTPUT_TYPE')
    require(all(k == 'function_call' for k in kinds) or kinds == ['message'], 'AMBIGUOUS_OUTPUT')
    # Missing accounting is uncertainty, not permission to discard valid effects.
    value.setdefault('usage', None)
    usage = value['usage']
    valid = (type(usage) is dict and set(usage) == {'input_tokens', 'output_tokens', 'total_tokens'}
             and all(type(v) is int and 0 <= v <= 1000000 for v in usage.values())
             and usage['input_tokens'] + usage['output_tokens'] == usage['total_tokens']
             and usage['output_tokens'] <= 2048)
    return value, valid

class SyntheticTransport:
    """Only literal in-memory response bytes or timeout sentinels are accepted."""
    def __init__(self, replies):
        require(type(replies) is list and len(replies) <= 4, 'SYNTHETIC_REPLY_LIMIT')
        require(all(type(x) is bytes or x is None for x in replies), 'SYNTHETIC_BYTES_REQUIRED')
        self.replies = list(replies)
        self.requests = []

    def exchange(self, value, timeout_seconds=90):
        require(timeout_seconds == 90, 'FIXED_DEADLINE')
        self.requests.append(clone(value))
        require(bool(self.replies), 'SYNTHETIC_REPLIES_EXHAUSTED')
        raw = self.replies.pop(0)
        if raw is None:
            raise TimeoutError('SYNTHETIC_TIMEOUT_POSSIBLE_PROCESSING')
        return raw
