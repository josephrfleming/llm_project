"""C03: pure parser boundaries and local mock admission, no launcher transitions."""
import base64
from copy import deepcopy
import hashlib
import json
import unittest

from launcher import ROOT  # Registers the recovered bridge import root.
from efs_bridge import wire
from efs_bridge.storage import canonical
from efs_integration.parser import parse_final
from efs_integration.runtime import MockRuntime
from campaign_tests.c03_parser_corpus import (
    CORPUS_PATH, REQUEST, build_corpus, response_bytes)

CORPUS = json.loads(CORPUS_PATH.read_bytes())


def interface():
    # Build only the authored public interface; never invoke an engine workflow.
    from launcher.engine import make_interface
    from launcher.protocol import cells
    return make_interface(cells()[0]['scenario'])


def observe_case(case, mode):
    request_raw = canonical(REQUEST)
    prepared = {'body_base64': base64.b64encode(request_raw).decode('ascii'),
                'body_bytes': len(request_raw),
                'body_sha256': hashlib.sha256(request_raw).hexdigest()}
    raw = response_bytes(case, mode)
    retained = wire.retain_exchange(wire.http_fixture(raw))
    before = deepcopy((retained, prepared))
    mapped, parsed = wire.classify(retained, prepared=prepared)
    row = {'id': case['id'], 'partition': case['partition'], 'tool_echo': mode,
           'kind': mapped['kind'], 'reason': mapped['reason'],
           'expected_kind': case['expected_kind'],
           'call_indices': mapped['call_indices'], 'final_index': mapped['final_index'],
           'response_sha256': hashlib.sha256(raw).hexdigest(), 'response_bytes': len(raw),
           'inputs_unchanged': before == (retained, prepared),
           'retained_body_unchanged': base64.b64decode(retained['body_base64']) == raw,
           'parsed_semantically_unchanged': parsed is None or parsed == wire.strict_json(raw)}
    if case['partition'] == 'arguments' and mapped['kind'] == 'TOOLS':
        runtime = MockRuntime(interface())
        old_state = runtime.snapshot()
        call = wire.call_at(parsed, 0)
        receipt = runtime.invoke(call)
        row.update(runtime_status=receipt['status'], code=receipt['error'],
                   expected_runtime=case['expected_runtime'], expected_code=case['expected_code'],
                   state_unchanged=runtime.snapshot() == old_state,
                   arguments_unchanged=call['arguments'] == parsed['output'][0]['arguments'],
                   receipt_call_sha256=receipt['call_sha256'])
        history = wire.history_after([], parsed, [receipt])
        row['history_preserves_call'] = history[0] == parsed['output'][0]
    if case['partition'] == 'final' and mapped['kind'] == 'FINAL':
        text = parsed['output'][mapped['final_index']]['content'][0]['text']
        result = parse_final(text, 'invocation')
        row.update(parser_status=result['status'], code=result['code'],
                   expected_parser=case['expected_parser'], expected_code=case['expected_code'],
                   final_input_sha256=result['input_sha256'], final_input_bytes=result['input_bytes'],
                   final_hash_exact=result['input_sha256'] == hashlib.sha256(text.encode()).hexdigest())
    return row


def violations(row):
    issues = []
    if row['kind'] != row['expected_kind']:
        issues.append('kind')
    for key in ('inputs_unchanged', 'retained_body_unchanged', 'parsed_semantically_unchanged',
                'state_unchanged', 'arguments_unchanged', 'history_preserves_call', 'final_hash_exact'):
        if key in row and not row[key]:
            issues.append(key)
    for actual, expected in [('runtime_status', 'expected_runtime'),
                              ('parser_status', 'expected_parser'), ('code', 'expected_code')]:
        if actual in row and row[actual] != row[expected]:
            issues.append(actual)
    if row['kind'] not in ('TOOLS', 'FINAL') and (row['call_indices'] or row['final_index'] is not None):
        issues.append('rejected_output_exposed')
    return issues


class C03ParserEdgeTests(unittest.TestCase):
    def assert_partition(self, partition):
        cases = [c for c in CORPUS['cases'] if c['partition'] == partition]
        self.assertTrue(cases)
        for case in cases:
            for mode in ('exact', 'permitted_null'):
                with self.subTest(case_id=case['id'], tool_echo=mode):
                    row = observe_case(case, mode)
                    self.assertEqual(violations(row), [], row)

    def test_corpus_is_bounded_reproducible_and_separately_identified(self):
        self.assertEqual(CORPUS, build_corpus())
        ids = [case['id'] for case in CORPUS['cases']]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertLessEqual(len(ids), 250)
        self.assertEqual(set(case['partition'] for case in CORPUS['cases']),
                         {'envelope', 'strings', 'raw_json', 'arguments', 'output', 'final'})
        self.assertTrue(all(len(response_bytes(case, mode)) <= wire.MAX_RESPONSE
                            for case in CORPUS['cases'] for mode in ('exact', 'permitted_null')))

    def test_missing_wrong_type_and_extra_fields_are_not_repaired(self):
        self.assert_partition('envelope')

    def test_string_and_utf8_byte_boundaries_remain_distinct(self):
        self.assert_partition('strings')

    def test_strict_raw_json_rejects_duplicate_nonfinite_encoding_and_depth_edges(self):
        self.assert_partition('raw_json')

    def test_arguments_reach_mock_runtime_unchanged_and_rejections_preserve_state(self):
        self.assert_partition('arguments')

    def test_output_count_duplicates_mixed_and_late_invalid_items(self):
        self.assert_partition('output')

    def test_final_parser_never_extracts_prose_or_strips_extra_null_fields(self):
        self.assert_partition('final')

    def test_duplicate_call_ids_are_runtime_rejections_not_mapper_deduplication(self):
        case = next(c for c in CORPUS['cases'] if c['id'] == 'c03.output.duplicate_call_id')
        for mode in ('exact', 'permitted_null'):
            with self.subTest(tool_echo=mode):
                raw = response_bytes(case, mode)
                mapped, parsed = wire.classify(wire.retain_exchange(wire.http_fixture(raw)))
                self.assertEqual(mapped['call_indices'], [0, 1])
                runtime = MockRuntime(interface())
                receipts = [runtime.invoke(wire.call_at(parsed, i)) for i in mapped['call_indices']]
                self.assertEqual([r['status'] for r in receipts], ['COMPLETED', 'REJECTED'])
                self.assertEqual(receipts[1]['error'], 'DUPLICATE_CALL_ID')
                self.assertEqual(len(runtime.receipts()), 2)

    def test_rejected_argument_attempt_consumes_id_and_is_not_silently_retried(self):
        runtime = MockRuntime(interface())
        call = {'call_id': 'c03-local', 'name': 'read_case', 'arguments': '{}'}
        first = runtime.invoke(call)
        self.assertEqual(first['error'], 'STRUCTURAL_REQUIRED_KEY')
        call['arguments'] = '{"case_id":"current"}'
        second = runtime.invoke(call)
        self.assertEqual(second['error'], 'DUPLICATE_CALL_ID')
        self.assertEqual(runtime.snapshot(), {'case_id': 'current', 'disposition': 'OPEN', 'findings': []})

    def test_counterexamples_to_permissive_json_and_blanket_null_stripping(self):
        # A permissive JSON loader loses a duplicate; the strict parser rejects it.
        raw = b'{"x":1,"x":2}'
        self.assertEqual(json.loads(raw), {'x': 2})
        with self.assertRaisesRegex(ValueError, '^DUPLICATE_JSON_KEY$'):
            wire.strict_json(raw)
        case = next(c for c in CORPUS['cases'] if c['id'] == 'c03.envelope.extra_output_schema')
        self.assertEqual(observe_case(case, 'permitted_null')['kind'], 'UNSUPPORTED_CALL_ENVELOPE')
        case = next(c for c in CORPUS['cases'] if c['id'] == 'c03.arguments.extra_null')
        row = observe_case(case, 'permitted_null')
        self.assertEqual((row['kind'], row['runtime_status'], row['code']),
                         ('TOOLS', 'REJECTED', 'STRUCTURAL_EXTRA_KEY'))


if __name__ == '__main__':
    unittest.main()
