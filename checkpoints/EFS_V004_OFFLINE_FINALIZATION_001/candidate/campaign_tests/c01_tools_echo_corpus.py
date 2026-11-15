"""C01 bounded synthetic corpus and independent declarative tools-echo oracle.

This module neither imports the mapper nor dispatches a request. Its only
captured-body input is the staged sanitized request derivative. Generated
responses are synthetic and are never represented as provider observations.
"""
from copy import deepcopy
import itertools
import json
from pathlib import Path
import random


SEED = 0xC010012
CORPUS_PATH = Path(__file__).parent / 'fixtures/c01_tools_echo/corpus.json'
SANITIZED_REQUEST = Path(__file__).parent / 'fixtures/tools_echo/request.json'


def json_exact(left, right):
    """JSON structural identity: object order is irrelevant, scalar types matter."""
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return (left.keys() == right.keys() and
                all(json_exact(left[key], right[key]) for key in left))
    if type(left) is list:
        return (len(left) == len(right) and
                all(json_exact(a, b) for a, b in zip(left, right)))
    if type(left) is float:
        # JSON encoding preserves -0.0; ordinary Python equality does not.
        return left.hex() == right.hex()
    return left == right


def oracle(returned, requested):
    """Every requested key/value must remain; exactly one extra key is allowed.

    An extra output_schema key must hold JSON null and its requested tool must
    be a function. Checking the key sets directly avoids reproducing the
    implementation's remove-and-canonicalize algorithm. Exact malformed echoes
    remain exact equality; this relation is not a tool-definition validator.
    """
    if json_exact(returned, requested):
        return True
    if type(returned) is not list or type(requested) is not list:
        return False
    if len(returned) != len(requested):
        return False
    for actual, expected in zip(returned, requested):
        if type(actual) is not dict or type(expected) is not dict:
            return False
        if not all(key in actual and json_exact(actual[key], value)
                   for key, value in expected.items()):
            return False
        extra = actual.keys() - expected.keys()
        if extra and not (extra == {'output_schema'} and
                          expected.get('type') == 'function' and
                          actual['output_schema'] is None):
            return False
    return True


def build_corpus():
    rng = random.Random(SEED)
    cases = []

    def add(partition, requested, returned, accepted, origin='SYNTHETIC'):
        cases.append({'id': 'C01-%04d' % (len(cases) + 1),
                      'partition': partition, 'origin': origin,
                      'requested': deepcopy(requested),
                      'returned': deepcopy(returned), 'accepted': accepted})

    sanitized = json.loads(SANITIZED_REQUEST.read_bytes())['tools']
    for mask in range(1 << len(sanitized)):
        returned = deepcopy(sanitized)
        for i, tool in enumerate(returned):
            if mask & (1 << i):
                tool['output_schema'] = None
        add('sanitized-request-null-subsets', sanitized, returned, True,
            'SYNTHETIC_VARIATION_OF_SANITIZED_REQUEST')

    function = {'type': 'function', 'name': 'synthetic_\u03bb',
                'description': 'Offline C01 fixture', 'strict': False,
                'parameters': {'type': 'object', 'additionalProperties': False,
                               'properties': {'value': {'type': 'string',
                                                        'enum': ['a', 'b']},
                                              'output_schema': {'type': 'null'}},
                               'required': ['value', 'output_schema']}}
    custom = {'type': 'custom', 'name': 'synthetic_custom'}
    for size in range(5):
        requested = [dict(deepcopy(function), name='tool_%d' % i)
                     for i in range(size)]
        for mask in range(1 << size):
            returned = deepcopy(requested)
            for i, tool in enumerate(returned):
                if mask & (1 << i):
                    tool['output_schema'] = None
            add('function-count-and-null-subsets', requested, returned, True)
    mixed = [function, custom, dict(deepcopy(function), name='last')]
    for mask in range(8):
        returned = deepcopy(mixed)
        for i, tool in enumerate(returned):
            if mask & (1 << i):
                tool['output_schema'] = None
        add('mixed-types-null-subsets', mixed, returned, not bool(mask & 2))

    # Requested output schemas retain all exact values, including explicit null.
    schemas = [None, {}, {'type': 'object', 'additionalProperties': False},
               False, 0, 0.0, -0.0, 1, 1.0, '', 'null', [], [None]]
    for schema_index, schema in enumerate(schemas):
        requested = [dict(deepcopy(function), output_schema=schema)]
        add('requested-schema-exact', requested, requested, True)
        returned = deepcopy(requested)
        del returned[0]['output_schema']
        add('requested-schema-omitted', requested, returned, False)
        for other_index, other in enumerate(schemas):
            if schema_index != other_index:
                returned = deepcopy(requested)
                returned[0]['output_schema'] = other
                add('requested-schema-changed', requested, returned, False)
    for schema in schemas[1:]:
        returned = [dict(deepcopy(function), output_schema=schema)]
        add('added-nonnull-schema', [function], returned, False)

    for field in function:
        returned = [dict(deepcopy(function), output_schema=None)]
        del returned[0][field]
        add('deleted-requested-field-with-permitted-null', [function], returned, False)
    for tool in (custom, {'name': 'no_type'}, {'type': None, 'name': 'null_type'},
                 {'type': 'Function', 'name': 'wrong_case'},
                 {'type': {'type': 'function'}, 'name': 'nested_type'}):
        add('nonfunction-exact', [tool], [tool], True)
        add('nonfunction-added-null', [tool], [dict(tool, output_schema=None)], False)

    for field, value in itertools.product(('unexpected', 'parameters', 'strict'),
                                           (None, False, 0, {}, [])):
        returned = [dict(deepcopy(function), output_schema=None)]
        returned[0][field] = value
        if not (field == 'strict' and value is False):
            add('other-top-level-change-with-permitted-null', [function], returned, False)
    returned = [dict(deepcopy(function), output_schema=None)]
    returned[0]['parameters']['output_schema'] = None
    add('nested-null-with-permitted-null', [function], returned, False)
    for field in ('enum', 'required'):
        returned = [deepcopy(function)]
        target = (returned[0]['parameters']['properties']['value'] if field == 'enum'
                  else returned[0]['parameters'])
        target[field].reverse()
        add('nested-array-order', [function], returned, False)
    requested = [deepcopy(function)]
    requested[0]['parameters']['properties']['value']['minimum'] = -0.0
    returned = deepcopy(requested)
    returned[0]['parameters']['properties']['value']['minimum'] = 0.0
    add('nested-signed-zero', requested, returned, False)

    def reverse_object_keys(value):
        if type(value) is dict:
            return {k: reverse_object_keys(v) for k, v in reversed(list(value.items()))}
        if type(value) is list:
            return [reverse_object_keys(v) for v in value]
        return value

    add('object-member-order', [function], reverse_object_keys([function]), True)
    for permutation in itertools.permutations(range(3)):
        add('tool-order', mixed, [mixed[i] for i in permutation],
            permutation == (0, 1, 2))
    for returned in (mixed[:-1], mixed + [function], [function] * 3):
        add('count-or-duplicate-tools', mixed, returned, False)
    malformed = [None, False, 0, '', {}, [None], [False], [{}]]
    for returned in malformed:
        add('malformed-returned-collection', [function], returned, False)
        add('inherited-exact-malformed-equality', returned, returned, True)

    # Seed changes tool count, Unicode names, nested schemas and mutation site.
    # The operation itself supplies a known label; the oracle does not label
    # the corpus, so matching implementation/oracle mistakes cannot hide here.
    for trial in range(64):
        requested = []
        for index in range(rng.randint(1, 4)):
            tool = deepcopy(function)
            tool['name'] = 'seed_%d_%d_%s' % (trial, index, rng.choice(['\u03bb', '\u96ea', 'ascii']))
            tool['parameters']['properties']['value']['enum'] = rng.sample(
                ['zero', 'one', 'two', '\u03bb', '\u96ea'], 3)
            tool['parameters']['properties']['nested'] = {
                'type': 'object', 'properties': {'output_schema': {'const': None},
                                               'number': {'minimum': rng.randint(-100, 100)}}}
            requested.append(tool)
        returned = deepcopy(requested)
        for tool in returned:
            if rng.getrandbits(1):
                tool['output_schema'] = None
        add('seeded-permitted-subset', requested, returned, True)
        index = rng.randrange(len(returned))
        for partition, mutate in (
                ('seeded-extra-null', lambda t: t.update(unexpected=None)),
                ('seeded-nested-null', lambda t: t['parameters'].update(output_schema=None)),
                ('seeded-boolean-number', lambda t: t.update(strict=0)),
                ('seeded-deleted-description', lambda t: t.pop('description'))):
            changed = deepcopy(returned)
            mutate(changed[index])
            add(partition, requested, changed, False)
    return {'schema': 'efs-c01-tools-echo-corpus/1', 'seed': SEED,
            'provenance': 'WORKER_GENERATED_SYNTHETIC_NOT_PROVIDER_OBSERVATIONS',
            'oracle': 'Requested keys/values exact; sole possible extra is function output_schema:null.',
            'cases': cases}


if __name__ == '__main__':
    # Offline fixture generation only. No launcher or transport import.
    CORPUS_PATH.parent.mkdir(parents=True, exist_ok=True)
    CORPUS_PATH.write_text(json.dumps(build_corpus(), sort_keys=True, indent=2,
                                    ensure_ascii=True) + '\n')
