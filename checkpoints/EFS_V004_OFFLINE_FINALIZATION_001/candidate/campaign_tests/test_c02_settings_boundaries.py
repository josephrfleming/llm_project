"""Independent C02 characterization of pure response-setting checks only."""
import base64
from copy import deepcopy
import hashlib
import json
import unittest

from launcher import VENDOR  # Registers the recovered bridge import root.
from efs_bridge import wire
from efs_bridge.accounting import default_policy
from efs_bridge.storage import canonical
from campaign_tests.c02_settings_corpus import (
    CORPUS_PATH, FIXTURE, REQUEST, RESPONSE, apply_case, baseline, build_corpus)

CORPUS = json.loads(CORPUS_PATH.read_bytes())
EXPECTED_USAGE = json.loads((FIXTURE / 'usage_expected.json').read_bytes())


def prepared_body(value):
    raw = canonical(value)
    return {'body_base64': base64.b64encode(raw).decode('ascii'),
            'body_sha256': hashlib.sha256(raw).hexdigest(), 'body_bytes': len(raw)}


def observe_value(value, prepared):
    raw = canonical(value)
    retained = wire.retain_exchange(wire.http_fixture(raw))
    before = (canonical(value), canonical(prepared), canonical(retained))
    mapping, parsed = wire.classify(retained, default_policy(), prepared)
    return {'kind': mapping['kind'], 'reason': mapping['reason'],
            'call_indices': mapping['call_indices'], 'final_index': mapping['final_index'],
            'output_sha256': mapping['output_sha256'],
            'usage': mapping['usage'],
            'inputs_unchanged': before == (canonical(value), canonical(prepared), canonical(retained)),
            'retained_body_unchanged': base64.b64decode(retained['body_base64']) == raw,
            'parsed_body_unchanged': canonical(parsed) == raw,
            'response_sha256': hashlib.sha256(raw).hexdigest()}


def observe_case(case, tool_echo):
    return {'id': case['id'], 'partition': case['partition'], 'tool_echo': tool_echo,
            'expected_kind': case['expected_kind'], 'expected_reason': case['expected_reason'],
            **observe_value(apply_case(case, tool_echo), prepared_body(REQUEST))}


class C02SettingsBoundaryTests(unittest.TestCase):
    def assert_partition(self, *partitions):
        cases = [c for c in CORPUS['cases'] if c['partition'] in partitions]
        self.assertTrue(cases)
        for case in cases:
            for mode in ('exact', 'permitted_null'):
                with self.subTest(case_id=case['id'], tool_echo=mode):
                    row = observe_case(case, mode)
                    self.assertEqual((row['kind'], row['reason']),
                                     (case['expected_kind'], case['expected_reason']))
                    for key in ('inputs_unchanged', 'retained_body_unchanged', 'parsed_body_unchanged'):
                        self.assertTrue(row[key], key)
                    if row['kind'] == 'TOOLS':
                        self.assertEqual(row['call_indices'], [0])
                        self.assertIsNotNone(row['output_sha256'])
                    else:
                        self.assertEqual(row['call_indices'], [])
                        self.assertIsNone(row['output_sha256'])
                    self.assertIsNone(row['final_index'])
                    if row['kind'] not in ('MODEL_MISMATCH', 'SERVICE_TIER_UNVERIFIED'):
                        self.assertEqual(row['usage'], EXPECTED_USAGE)

    def test_corpus_is_explicit_reproducible_and_one_field_at_a_time(self):
        self.assertEqual(CORPUS, build_corpus())
        ids = [c['id'] for c in CORPUS['cases']]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(set(c['partition'] for c in CORPUS['cases']),
                         {'model', 'service_tier', 'instructions', 'max_output_tokens',
                          'store', 'stream', 'background', 'parallel_tool_calls',
                          'truncation', 'tool_choice', 'reasoning.effort', 'reasoning',
                          'text.format', 'text'})
        for case in CORPUS['cases']:
            with self.subTest(case_id=case['id']):
                value = apply_case(case, 'exact')
                restored = deepcopy(value)
                original = baseline('exact')
                path = case['partition'].split('.')
                parent, old = restored, original
                for part in path[:-1]:
                    parent, old = parent[part], old[part]
                parent[path[-1]] = deepcopy(old[path[-1]])
                self.assertEqual(canonical(restored), canonical(original))
                if case['operation'] == 'delete':
                    edited_parent = value
                    for part in path[:-1]:
                        edited_parent = edited_parent[part]
                    self.assertNotIn(path[-1], edited_parent)
                elif case['expected_kind'] != 'TOOLS':
                    self.assertNotEqual(canonical(value), canonical(original))

    def test_controls_replay_and_outbound_pins_remain_exact(self):
        from launcher.engine import make_interface
        from launcher.protocol import cells
        interface = make_interface(cells()[0]['scenario'])
        generated = wire.prepare(interface, wire.initial_history(interface))
        self.assertEqual(wire.request_value(generated), REQUEST)
        self.assertEqual(wire.MODEL, 'gpt-5.4-mini-2026-03-17')
        self.assertTrue(all('output_schema' not in tool for tool in REQUEST['tools']))
        for response in (RESPONSE, baseline('exact'), baseline('permitted_null')):
            with self.subTest(control_sha256=hashlib.sha256(canonical(response)).hexdigest()):
                row = observe_value(response, prepared_body(REQUEST))
                self.assertEqual(row['kind'], 'TOOLS')
                self.assertEqual(row['usage'], EXPECTED_USAGE)
                self.assertTrue(row['inputs_unchanged'])

    def test_model_pin_rejects_missing_aliases_types_and_whitespace(self):
        self.assert_partition('model')

    def test_service_tier_pin_rejects_missing_auto_priority_and_types(self):
        self.assert_partition('service_tier')

    def test_instruction_echo_is_exact_when_present_and_prepared(self):
        self.assert_partition('instructions')

    def test_max_output_tokens_preserves_integer_type_and_exact_value(self):
        self.assert_partition('max_output_tokens')

    def test_store_preserves_boolean_false(self):
        self.assert_partition('store')

    def test_stream_preserves_boolean_false(self):
        self.assert_partition('stream')

    def test_background_preserves_boolean_false(self):
        self.assert_partition('background')

    def test_parallel_tool_calls_preserves_boolean_false(self):
        self.assert_partition('parallel_tool_calls')

    def test_truncation_preserves_disabled(self):
        self.assert_partition('truncation')

    def test_tool_choice_preserves_auto(self):
        self.assert_partition('tool_choice')

    def test_reasoning_effort_and_present_container_remain_checked(self):
        self.assert_partition('reasoning.effort', 'reasoning')

    def test_text_format_and_present_container_remain_checked(self):
        self.assert_partition('text.format', 'text')

    def test_instructions_bind_to_prepared_request_not_a_global_literal(self):
        request = deepcopy(REQUEST)
        request['instructions'] = 'C02 synthetic alternate request instructions'
        response = baseline('permitted_null')
        row = observe_value(response, prepared_body(request))
        self.assertEqual((row['kind'], row['reason']),
                         ('RETURNED_SETTINGS_MISMATCH', 'instructions'))
        response['instructions'] = request['instructions']
        self.assertEqual(observe_value(response, prepared_body(request))['kind'], 'TOOLS')

    def assert_instruction_pairs(self, pairs):
        for label, requested, mutated in pairs:
            # Alternate instructions are synthetic, never sent to a provider.
            # A positive control prevents an always-reject rule from passing.
            self.assertNotEqual(requested.encode('utf-8'), mutated.encode('utf-8'))
            request = deepcopy(REQUEST)
            request['instructions'] = requested
            prepared = prepared_body(request)
            for mode in ('exact', 'permitted_null'):
                for accepted, text in ((True, requested), (False, mutated)):
                    with self.subTest(case_id=label, tool_echo=mode, accepted=accepted):
                        response = baseline(mode)
                        response['instructions'] = text
                        row = observe_value(response, prepared)
                        expected = ('TOOLS', 'TOOLS') if accepted else (
                            'RETURNED_SETTINGS_MISMATCH', 'instructions')
                        self.assertEqual((row['kind'], row['reason']), expected)
                        self.assertEqual(row['call_indices'], [0] if accepted else [])
                        self.assertIsNone(row['final_index'])
                        if not accepted:
                            self.assertIsNone(row['output_sha256'])
                        self.assertEqual(row['usage'], EXPECTED_USAGE)
                        for key in ('inputs_unchanged', 'retained_body_unchanged',
                                    'parsed_body_unchanged'):
                            self.assertTrue(row[key], key)

    def test_instruction_unicode_is_not_normalized_or_visually_folded(self):
        self.assert_instruction_pairs([
            ('nfc_to_nfd', 'Read caf\u00e9', 'Read cafe\u0301'),
            ('nfd_to_nfc', 'Read cafe\u0301', 'Read caf\u00e9'),
            ('nonbreaking_space', 'Read case', 'Read\u00a0case'),
            ('zero_width_space', 'Read case', 'Read\u200b case'),
            ('fullwidth_letter', 'Read case', '\uff32ead case'),
        ])

    def test_instruction_line_endings_and_controls_are_not_trimmed(self):
        self.assert_instruction_pairs([
            ('lf_to_crlf', 'Read\ncase', 'Read\r\ncase'),
            ('crlf_to_lf', 'Read\r\ncase', 'Read\ncase'),
            ('tab_to_space', 'Read\tcase', 'Read case'),
            ('trailing_newline', 'Read case', 'Read case\n'),
            ('embedded_nul', 'Read case', 'Read\x00 case'),
        ])

    def test_unprepared_mapper_has_no_instruction_or_tools_binding(self):
        # Inherited API limit, not integration evidence or a proposed relaxation.
        for field, value in (('instructions', None), ('tools', [{'synthetic': True}])):
            with self.subTest(field=field):
                response = baseline('permitted_null')
                response[field] = value
                self.assertEqual(observe_value(response, None)['kind'], 'TOOLS')
                row = observe_value(response, prepared_body(REQUEST))
                self.assertEqual((row['kind'], row['reason']),
                                 ('RETURNED_SETTINGS_MISMATCH', field))
        # Model and tier do not depend on prepared request availability.
        for field, kind in (('model', 'MODEL_MISMATCH'),
                            ('service_tier', 'SERVICE_TIER_UNVERIFIED')):
            response = baseline('permitted_null'); response[field] = None
            self.assertEqual(observe_value(response, None)['kind'], kind)

    def test_optional_echo_omission_and_unpinned_metadata_are_explicit_limits(self):
        response = baseline('permitted_null')
        for field in ('instructions', 'tools', 'max_output_tokens', 'store', 'stream',
                      'background', 'parallel_tool_calls', 'truncation', 'tool_choice',
                      'reasoning', 'text'):
            response.pop(field)
        self.assertEqual(observe_value(response, prepared_body(REQUEST))['kind'], 'TOOLS')
        for field, value in (('include', ['synthetic-unpinned']),
                             ('synthetic_unknown_metadata', None),
                             ('reasoning', {'effort': 'none', 'synthetic_extra': None}),
                             ('text', {'format': {'type': 'text'}, 'synthetic_extra': None})):
            with self.subTest(field=field):
                response = baseline('permitted_null'); response[field] = value
                self.assertEqual(observe_value(response, prepared_body(REQUEST))['kind'], 'TOOLS')

    def test_prepared_request_byte_binding_is_not_bypassed_by_null_echo(self):
        prepared = prepared_body(REQUEST)
        for field, value in (('body_sha256', '0' * 64),
                             ('body_bytes', prepared['body_bytes'] + 1),
                             ('body_base64', base64.b64encode(b'{}').decode('ascii'))):
            changed = deepcopy(prepared); changed[field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, '^REQUEST_BYTES_PIN$'):
                observe_value(baseline('permitted_null'), changed)
