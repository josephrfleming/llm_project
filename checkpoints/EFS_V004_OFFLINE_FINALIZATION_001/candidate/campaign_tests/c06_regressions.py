"""Small synthetic C05 survivor fixtures, applied only to the pure mapper.

Recipes avoid storing a 64 KiB repeated string. Expected labels live in the
fixture, independently of observations. No request is dispatched.
"""
import base64
from copy import deepcopy
import hashlib
import json
from pathlib import Path

from launcher import ROOT
from efs_bridge import wire
from efs_bridge.storage import canonical

FIXTURE = Path(__file__).parent / 'fixtures/c06_regressions/corpus.json'
BASE = Path(__file__).parent / 'fixtures/tools_echo'


def load_corpus():
    return json.loads(FIXTURE.read_bytes())


def materials(case, mode='permitted_null'):
    request = json.loads((BASE / 'request.json').read_bytes())
    response = json.loads((BASE / 'response.json').read_bytes())
    if case['partition'] == 'mixed_schema_echo':
        request['tools'] = deepcopy(case['requested'])
        response['tools'] = deepcopy(case['returned'])
    elif case['partition'] == 'utf8_final_boundary':
        if mode == 'exact':
            response['tools'] = deepcopy(request['tools'])
        elif mode != 'permitted_null':
            raise ValueError('C06_TOOL_ECHO_MODE')
        recipe = case['text_recipe']
        text = recipe['repeat'] * recipe['count'] + recipe['suffix']
        response['output'] = [{
            'id': 'msg_c06_synthetic', 'type': 'message', 'status': 'completed',
            'role': 'assistant', 'content': [
                {'type': 'output_text', 'text': text, 'annotations': []}]}]
    else:
        raise ValueError('C06_PARTITION')
    raw_request = canonical(request)
    prepared = {'body_base64': base64.b64encode(raw_request).decode('ascii'),
                'body_sha256': hashlib.sha256(raw_request).hexdigest(),
                'body_bytes': len(raw_request)}
    raw_response = canonical(response)
    exchange = wire.retain_exchange(wire.http_fixture(raw_response))
    return request, response, prepared, exchange


def observe(case, mode='permitted_null'):
    request, response, prepared, exchange = materials(case, mode)
    before = canonical([case, request, response, prepared, exchange])
    mapping, parsed = wire.classify(exchange, prepared=prepared)
    result = {'id': case['id'], 'mode': mode,
              'kind': mapping['kind'], 'reason': mapping['reason'],
              'call_indices': mapping['call_indices'], 'final_index': mapping['final_index'],
              'helper_accepted': wire._tools_echo_equal(response['tools'], request['tools']),
              'inputs_unchanged': before == canonical([case, request, response, prepared, exchange]),
              'retained_unchanged': base64.b64decode(exchange['body_base64']) == canonical(response),
              'parsed_unchanged': canonical(parsed) == canonical(response),
              'response_sha256': exchange['body_sha256']}
    if case['partition'] == 'utf8_final_boundary':
        text = response['output'][0]['content'][0]['text']
        result.update(character_count=len(text), utf8_bytes=len(text.encode('utf-8')))
    return result
