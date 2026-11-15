"""C02's explicit, bounded, synthetic one-field response mutations.

Expected labels describe the recovered interface contract, independently of the
mapper's result. Missing optional echoes and unpinned fields are characterized
as limits, never promoted to a stricter validation policy.
"""
from copy import deepcopy
import json
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent / 'fixtures/tools_echo'
CORPUS_PATH = Path(__file__).resolve().parent / 'fixtures/c02_settings/corpus.json'
REQUEST = json.loads((FIXTURE / 'request.json').read_bytes())
RESPONSE = json.loads((FIXTURE / 'response.json').read_bytes())


def build_corpus():
    cases = []

    def add(field, label, value=None, *, delete=False, accepted=False, kind=None):
        kind = kind or ('TOOLS' if accepted else 'RETURNED_SETTINGS_MISMATCH')
        cases.append({'id': 'c02.' + field + '.' + label, 'partition': field,
                      'operation': 'delete' if delete else 'set', 'value': value,
                      'expected_kind': kind,
                      'expected_reason': kind if kind != 'RETURNED_SETTINGS_MISMATCH' else field})

    for field, rejected, variants in (
            ('model', 'MODEL_MISMATCH',
             ['gpt-5.4-mini', 'gpt-6-luna', REQUEST['model'] + ' ',
              REQUEST['model'].upper(), '', None, False, 0, [], {}]),
            ('service_tier', 'SERVICE_TIER_UNVERIFIED',
             ['auto', 'flex', 'priority', 'DEFAULT', 'default ', '', None, False, 0, [], {}])):
        add(field, 'exact', REQUEST[field], accepted=True)
        add(field, 'missing', delete=True, kind=rejected)
        for index, value in enumerate(variants):
            add(field, 'invalid_%02d' % index, value, kind=rejected)

    # These are echo checks: omission remains accepted, explicit null does not.
    scalar_variants = {
        'instructions': ['', REQUEST['instructions'] + ' ',
                         REQUEST['instructions'].replace(' ', '\n', 1),
                         'synthetic replacement', None, False, 0, [], {}],
        'max_output_tokens': [2047, 2049, 0, -1, 2048.0, '2048', True, None, [], {}],
        'store': [True, 0, 0.0, 'false', None, [], {}],
        'stream': [True, 0, 0.0, 'false', None, [], {}],
        'background': [True, 0, 0.0, 'false', None, [], {}],
        'parallel_tool_calls': [True, 0, 0.0, 'false', None, [], {}],
        'truncation': ['auto', 'DISABLED', 'disabled ', '', None, False, [], {}],
        'tool_choice': ['none', 'required', {'type': 'function', 'name': 'read_case'},
                        'AUTO', '', None, False, [], {}],
    }
    for field, values in scalar_variants.items():
        add(field, 'exact', REQUEST[field], accepted=True)
        add(field, 'missing_optional_echo', delete=True, accepted=True)
        for index, value in enumerate(values):
            add(field, 'invalid_%02d' % index, value)

    for field, outer, inner, invalid in (
            ('reasoning.effort', 'reasoning', 'effort',
             ['low', 'minimal', '', None, False, 0, [], {}]),
            ('text.format', 'text', 'format',
             [{'type': 'json_object'}, {'type': 'TEXT'}, {'type': 'text', 'extra': None},
              {}, None, False, 'text', []])):
        add(field, 'exact', REQUEST[outer][inner], accepted=True)
        # A present outer object must contain its pinned inner setting.
        add(field, 'missing_required_inner', delete=True)
        for index, value in enumerate(invalid):
            add(field, 'invalid_%02d' % index, value)
        add(outer, 'missing_optional_outer', delete=True, accepted=True)
        for index, value in enumerate([None, False, 0, '', [], {}]):
            add(outer, 'invalid_container_%02d' % index, value,
                kind='RETURNED_SETTINGS_MISMATCH')
            cases[-1]['expected_reason'] = field

    return {'schema': 'efs-c02-settings-corpus/1', 'task_id': 'C02',
            'provenance': 'SYNTHETIC_MUTATIONS_OF_SANITIZED_DERIVATIVE',
            'scope': 'One setting mutation per response; exact and permitted-null tool echoes tested separately.',
            'cases': cases}


def baseline(tool_echo):
    value = deepcopy(RESPONSE)
    # The sanitized response omits stream. Explicitly supply its exact pinned
    # value so every scalar boundary has the same present/missing controls.
    value['stream'] = False
    if tool_echo == 'exact':
        value['tools'] = deepcopy(REQUEST['tools'])
    elif tool_echo != 'permitted_null':
        raise ValueError('C02_TOOL_ECHO_MODE')
    return value


def apply_case(case, tool_echo):
    value = baseline(tool_echo)
    parts = case['partition'].split('.')
    parent = value
    for part in parts[:-1]:
        parent = parent[part]
    if case['operation'] == 'delete':
        del parent[parts[-1]]
    else:
        parent[parts[-1]] = deepcopy(case['value'])
    return value
