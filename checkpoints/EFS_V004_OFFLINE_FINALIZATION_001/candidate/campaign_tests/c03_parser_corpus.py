"""Finite synthetic parser corpus; expected labels never call the implementation.

Recipes keep the checked corpus small, including byte/depth boundary cases.
All calls are data for local mock tools, never commands to execute.
"""
from copy import deepcopy
import json
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent / 'fixtures/tools_echo'
CORPUS_PATH = Path(__file__).resolve().parent / 'fixtures/c03_parser/corpus.json'
REQUEST = json.loads((FIXTURE / 'request.json').read_bytes())
RESPONSE = json.loads((FIXTURE / 'response.json').read_bytes())
FINDING = {'schema': 'efs-finding/2', 'question': 'invocation', 'status': 'UNKNOWN',
           'claims': {}, 'citations': {}, 'unresolved': {}}


def build_corpus():
    cases = []

    def add(partition, label, recipe, kind, code=None, **extra):
        cases.append({'id': 'c03.' + partition + '.' + label, 'partition': partition,
                      'recipe': recipe, 'expected_kind': kind,
                      'expected_code': code, **extra})

    for field in ('type', 'id', 'call_id', 'name', 'arguments', 'status'):
        missing = ('INVALID_OUTPUT_ITEM' if field == 'id' else
                   'UNSUPPORTED_OUTPUT_TYPE' if field == 'type' else 'UNSUPPORTED_CALL_ENVELOPE')
        add('envelope', field + '_missing', {'delete': field}, missing)
        values = [None, False, 0, [], {}]
        if field != 'arguments':
            values.append('')
        for i, value in enumerate(values):
            kind = ('INVALID_OUTPUT_ITEM' if field == 'id' else
                    'UNSUPPORTED_OUTPUT_TYPE' if field == 'type' else 'UNSUPPORTED_CALL_ENVELOPE')
            add('envelope', field + '_type_%d' % i, {'set': {field: value}}, kind)
    for field in ('async', 'caller', 'namespace', 'output_schema', 'extra'):
        add('envelope', 'extra_' + field, {'set': {field: None}}, 'UNSUPPORTED_CALL_ENVELOPE')
    for field, maximum in (('id', 256), ('call_id', 256), ('name', 80)):
        for size in (maximum, maximum + 1):
            add('strings', field + '_%d' % size, {'repeat': [field, 'x', size]},
                'TOOLS' if size == maximum else
                'INVALID_OUTPUT_ITEM' if field == 'id' else 'UNSUPPORTED_CALL_ENVELOPE')
    for field in ('id', 'call_id', 'name'):
        for i, value in enumerate([' ', '\n', '\x00', 'é', 'e\u0301']):
            add('strings', field + '_opaque_%d' % i, {'set': {field: value}}, 'TOOLS')
    for size in (33791, 33792, 33793):
        add('strings', 'arguments_ascii_%d' % size,
            {'argument_bytes': [size, ' ']}, 'TOOLS' if size <= 33792 else 'UNSUPPORTED_CALL_ENVELOPE')
    for count in (16896, 16897):
        add('strings', 'arguments_utf8_%d' % count,
            {'repeat': ['arguments', 'é', count]},
            'TOOLS' if count == 16896 else 'UNSUPPORTED_CALL_ENVELOPE')

    raw_cases = [('empty', '', 'MALFORMED_JSON'), ('truncated', '{', 'MALFORMED_JSON'),
                 ('trailing', '{} x', 'MALFORMED_JSON'), ('two_documents', '{}{}', 'MALFORMED_JSON'),
                 ('single_quotes', "{'x':1}", 'MALFORMED_JSON'),
                 ('comment', '{/*x*/}', 'MALFORMED_JSON'),
                 ('duplicate_root', '{"x":1,"x":2}', 'MALFORMED_JSON'),
                 ('duplicate_nested', '{"x":{"a":1,"a":1}}', 'MALFORMED_JSON'),
                 ('duplicate_escaped', '{"x":1,"\\u0078":1}', 'MALFORMED_JSON'),
                 ('nan', '{"x":NaN}', 'MALFORMED_JSON'),
                 ('infinity', '{"x":Infinity}', 'MALFORMED_JSON'),
                 ('negative_infinity', '{"x":-Infinity}', 'MALFORMED_JSON'),
                 ('exponent_overflow', '{"x":1e999}', 'MALFORMED_JSON'),
                 ('surrogate_value', '{"x":"\\ud800"}', 'MALFORMED_JSON'),
                 ('surrogate_key', '{"\\udfff":1}', 'MALFORMED_JSON'),
                 ('bom', '\ufeff{}', 'MALFORMED_JSON')]
    for label, raw, kind in raw_cases:
        add('raw_json', label, {'raw': raw}, kind)
    for label, raw in [('null', 'null'), ('array', '[]'), ('string', '"x"'),
                       ('integer', '1'), ('bool', 'true'), ('object', '{}')]:
        add('raw_json', label, {'raw': raw}, 'INVALID_RESPONSE_WRAPPER')
    add('raw_json', 'invalid_utf8', {'hex': 'fffe'}, 'MALFORMED_JSON')
    add('raw_json', 'deep_1100', {'depth': 1100}, 'MALFORMED_JSON')
    add('raw_json', 'huge_integer', {'digits': 5000}, 'MALFORMED_JSON')

    arguments = [('valid', '{"case_id":"current"}', 'COMPLETED', None),
                 ('whitespace', ' \n { "case_id" : "current" } \t', 'COMPLETED', None),
                 ('escaped_key', '{"case_\\u0069d":"current"}', 'COMPLETED', None),
                 ('empty', '', 'REJECTED', 'INVALID_JSON_DOCUMENT'),
                 ('trailing_comma', '{"case_id":"current",}', 'REJECTED', 'INVALID_JSON_DOCUMENT'),
                 ('duplicate', '{"case_id":"current","case_id":"current"}', 'REJECTED', 'DUPLICATE_JSON_KEY'),
                 ('escaped_duplicate', '{"case_id":"current","case_\\u0069d":"current"}', 'REJECTED', 'DUPLICATE_JSON_KEY'),
                 ('prose', 'answer: {"case_id":"current"}', 'REJECTED', 'INVALID_JSON_DOCUMENT'),
                 ('fence', '```json\n{"case_id":"current"}\n```', 'REJECTED', 'INVALID_JSON_DOCUMENT'),
                 ('bom', '\ufeff{"case_id":"current"}', 'REJECTED', 'INVALID_JSON_DOCUMENT'),
                 ('missing', '{}', 'REJECTED', 'STRUCTURAL_REQUIRED_KEY'),
                 ('extra_null', '{"case_id":"current","extra":null}', 'REJECTED', 'STRUCTURAL_EXTRA_KEY'),
                 ('wrong_case', '{"case_id":"other"}', 'REJECTED', 'STRUCTURAL_ENUM_MISMATCH'),
                 ('case_type', '{"case_id":false}', 'REJECTED', 'STRUCTURAL_TYPE_MISMATCH'),
                 ('nan', '{"case_id":NaN}', 'REJECTED', 'NONFINITE_JSON'),
                 ('overflow', '{"case_id":1e999}', 'REJECTED', 'NONFINITE_JSON'),
                 # The frozen inner parser canonicalizes with ASCII escapes;
                 # the case_id enum rejects this, unlike the outer UTF-8 mapper.
                 ('surrogate', '{"case_id":"\\ud800"}', 'REJECTED', 'STRUCTURAL_ENUM_MISMATCH')]
    for label, text, status, code in arguments:
        add('arguments', label, {'set': {'arguments': text}}, 'TOOLS', code,
            expected_runtime=status)
    for value in (None, False, 1, [], 'current'):
        add('arguments', 'root_%d' % len(cases),
            {'set': {'arguments': json.dumps(value)}}, 'TOOLS', 'STRUCTURAL_TYPE_MISMATCH',
            expected_runtime='REJECTED')
    for size in (33791, 33792):
        add('arguments', 'padded_%d' % size, {'argument_bytes': [size, ' ']}, 'TOOLS',
            expected_runtime='COMPLETED')
    add('arguments', 'depth_33', {'arguments_depth': 33}, 'TOOLS', 'JSON_COMPLEXITY_LIMIT',
        expected_runtime='REJECTED')
    for label, cid, code in [('id80', 'a' * 80, None), ('id81', 'a' * 81, 'CALL_ID'),
                             ('space', 'x y', 'CALL_ID'), ('unicode', 'é', 'CALL_ID')]:
        add('arguments', label, {'set': {'call_id': cid}}, 'TOOLS', code,
            expected_runtime='REJECTED' if code else 'COMPLETED')
    add('arguments', 'unknown_tool', {'set': {'name': 'synthetic_unknown_tool'}},
        'TOOLS', 'UNKNOWN_TOOL', expected_runtime='REJECTED')

    for count, kind in [(0, 'INVALID_OUTPUT_LIST'), (1, 'TOOLS'), (64, 'TOOLS'), (65, 'INVALID_OUTPUT_LIST')]:
        add('output', 'count_%d' % count, {'calls': count}, kind)
    for label, recipe, kind in [
            ('duplicate_item_id', {'duplicate_item_id': True}, 'DUPLICATE_OUTPUT_ITEM_ID'),
            ('duplicate_call_id', {'duplicate_call_id': True}, 'TOOLS'),
            ('mixed_final', {'mixed_final': True}, 'AMBIGUOUS_OUTPUT'),
            ('late_invalid', {'late_invalid': True}, 'UNSUPPORTED_CALL_ENVELOPE')]:
        add('output', label, recipe, kind)

    valid = json.dumps(FINDING, separators=(',', ':'))
    finals = [('valid', valid, 'PARSED', None),
              ('prose', 'Answer: ' + valid, 'REJECTED', 'INVALID_JSON_DOCUMENT'),
              ('fence', '```json\n' + valid + '\n```', 'REJECTED', 'INVALID_JSON_DOCUMENT'),
              ('duplicate', valid.replace('"schema":', '"schema":"efs-finding/2","schema":'),
               'REJECTED', 'DUPLICATE_JSON_KEY'),
              ('extra_null', valid[:-1] + ',"extra":null}', 'REJECTED', 'STRUCTURAL_EXTRA_KEY'),
              ('null', 'null', 'REJECTED', 'STRUCTURAL_TYPE_MISMATCH')]
    for label, text, status, code in finals:
        add('final', label, {'final': text}, 'FINAL', code, expected_parser=status)
    for field in FINDING:
        value = deepcopy(FINDING); del value[field]
        add('final', 'missing_' + field, {'final': json.dumps(value)}, 'FINAL',
            'STRUCTURAL_REQUIRED_KEY', expected_parser='REJECTED')
    for size in (32768, 32769, 65536, 65537):
        add('final', 'bytes_%d' % size, {'final_bytes': size},
            'FINAL' if size <= 65536 else 'FINAL_SIZE_LIMIT',
            'JSON_SIZE_LIMIT' if size > 32768 else None,
            expected_parser='PARSED' if size == 32768 else 'REJECTED')
    return {'schema': 'efs-c03-parser-corpus/1', 'task_id': 'C03',
            'provenance': 'SYNTHETIC_MUTATIONS_NOT_PROVIDER_OBSERVATIONS',
            'seed': None, 'generation': 'FINITE_ENUMERATION_NO_RANDOMNESS', 'cases': cases}


def response_bytes(case, mode):
    recipe = case['recipe']
    if 'raw' in recipe:
        return recipe['raw'].encode('utf-8')
    if 'hex' in recipe:
        return bytes.fromhex(recipe['hex'])
    if 'depth' in recipe:
        return ('[' * recipe['depth'] + '0' + ']' * recipe['depth']).encode('ascii')
    if 'digits' in recipe:
        return ('{"x":' + '1' * recipe['digits'] + '}').encode('ascii')
    value = deepcopy(RESPONSE)
    if mode == 'exact':
        value['tools'] = deepcopy(REQUEST['tools'])
    elif mode != 'permitted_null':
        raise ValueError('C03_ECHO_MODE')
    item = value['output'][0]
    item.update(deepcopy(recipe.get('set', {})))
    if 'delete' in recipe:
        del item[recipe['delete']]
    if 'repeat' in recipe:
        field, char, count = recipe['repeat']; item[field] = char * count
    if 'argument_bytes' in recipe:
        size, char = recipe['argument_bytes']
        text = '{"case_id":"current"}'
        item['arguments'] = text + char * (size - len(text))
    if 'arguments_depth' in recipe:
        depth = recipe['arguments_depth']; item['arguments'] = '[' * depth + '0' + ']' * depth
    if 'calls' in recipe:
        value['output'] = [{**deepcopy(item), 'id': 'fc_%d' % i, 'call_id': 'call_%d' % i}
                           for i in range(recipe['calls'])]
    if recipe.get('duplicate_item_id') or recipe.get('duplicate_call_id'):
        second = deepcopy(item)
        if recipe.get('duplicate_call_id'):
            second['id'] = 'fc_other'
        value['output'].append(second)
    if recipe.get('late_invalid'):
        second = {**deepcopy(item), 'id': 'fc_other', 'call_id': 'call_other', 'extra': None}
        value['output'].append(second)
    if 'final' in recipe or 'final_bytes' in recipe or recipe.get('mixed_final'):
        text = recipe.get('final', json.dumps(FINDING, separators=(',', ':')))
        if 'final_bytes' in recipe:
            text += ' ' * (recipe['final_bytes'] - len(text.encode('utf-8')))
        message = {'id': 'msg_synthetic_c03', 'type': 'message', 'status': 'completed',
                   'role': 'assistant', 'content': [{'type': 'output_text', 'text': text,
                                                     'annotations': []}]}
        value['output'] = [item, message] if recipe.get('mixed_final') else [message]
    return json.dumps(value, ensure_ascii=True, allow_nan=False,
                      separators=(',', ':')).encode('ascii')
