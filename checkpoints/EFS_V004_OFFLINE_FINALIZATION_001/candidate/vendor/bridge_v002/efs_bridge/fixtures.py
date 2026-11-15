"""Deterministic authored interoperability fixtures derived from accepted 009.

These are NOT captured provider responses. Finding text and argument strings
are copied verbatim from the twelve previously frozen literal examples.
"""
import base64
import json
from copy import deepcopy
from . import BASE
from .storage import canonical
from .wire import MODEL, http_fixture


def usage(input_tokens=10, output_tokens=5, cached=0, reasoning=0):
    return {'input_tokens': input_tokens, 'output_tokens': output_tokens,
            'total_tokens': input_tokens + output_tokens,
            'input_tokens_details': {'cached_tokens': cached},
            'output_tokens_details': {'reasoning_tokens': reasoning}}


def function_item(call, index=0):
    return {'type': 'function_call', 'id': 'fc_authored_' + str(index),
            'status': 'completed', **deepcopy(call)}


def final_item(text, index=0):
    return {'type': 'message', 'id': 'msg_authored_' + str(index), 'status': 'completed',
            'role': 'assistant', 'content': [{'type': 'output_text', 'text': text, 'annotations': []}]}


def envelope(output, ordinal=0):
    return {'id': 'resp_authored_' + str(ordinal), 'object': 'response',
            'model': MODEL, 'service_tier': 'default', 'status': 'completed',
            'error': None, 'incomplete_details': None, 'output': deepcopy(output), 'usage': usage()}


def fixture(cell_id):
    path = BASE / 'candidate' / 'fixtures' / 'smoke' / (cell_id + '.json')
    value = json.loads(path.read_text('utf-8'))
    exchanges = []
    for turn, encoded in enumerate(value['response_bodies_base64']):
        old = json.loads(base64.b64decode(encoded))
        output = []
        for index, item in enumerate(old['output']):
            number = turn * 100 + index
            if item['type'] == 'function_call':
                output.append(function_item({k: v for k, v in item.items() if k != 'type'}, number))
            else:
                output.append(final_item(item['text'], number))
        exchanges.append(http_fixture(canonical(envelope(output, turn)),
            headers={'content-type': 'application/json', 'x-request-id': 'authored-fixture-' + str(turn)}))
    return {'id': cell_id, 'scenario': value['scenario']}, exchanges


def smoke():
    original = json.loads((BASE / 'candidate' / 'protocol' / 'SMOKE_MANIFEST.json').read_text('utf-8'))
    cells, exchanges = [], []
    for entry in original['cells']:
        cell, replies = fixture(entry['id'])
        cells.append(cell); exchanges.extend(replies)
    return cells, exchanges
