"""C06: reduced regressions for two observed C05 coverage gaps."""
from copy import deepcopy
import hashlib
import unittest

from launcher import ROOT
from efs_bridge import wire
from campaign_tests.c06_regressions import BASE, load_corpus, materials, observe


class C06RegressionTests(unittest.TestCase):
    def test_every_fixture_has_bound_origin_and_explicit_expectation(self):
        corpus = load_corpus()
        self.assertEqual(corpus['schema'], 'efs-c06-regression-corpus/1')
        self.assertEqual(corpus['provenance'], 'SYNTHETIC_C05_SURVIVOR_REDUCTIONS_NOT_MODEL_OBSERVATIONS')
        self.assertEqual(len(corpus['cases']), 7)
        self.assertEqual(len({c['id'] for c in corpus['cases']}), 7)
        for name, expected in corpus['base_fixture_sha256'].items():
            with self.subTest(base=name):
                self.assertEqual(hashlib.sha256((BASE / name).read_bytes()).hexdigest(), expected)
        for case in corpus['cases']:
            with self.subTest(case=case['id']):
                origin = case['origin']
                self.assertEqual(origin['task_id'], 'C05')
                self.assertTrue(origin['reduction'])
                path = origin['evidence_path']
                self.assertTrue(path.startswith('candidate/work_evidence/C05/'))
                self.assertEqual(hashlib.sha256((ROOT.parent / path).read_bytes()).hexdigest(),
                                 origin['evidence_sha256'])
                self.assertTrue(case['expected_behavior'])
                self.assertIn(case['expected']['kind'], ('TOOLS', 'RETURNED_SETTINGS_MISMATCH',
                                                        'FINAL', 'FINAL_SIZE_LIMIT'))

    def assert_mapping(self, row, expected):
        for key, value in expected.items():
            self.assertEqual(row[key], value, row)
        self.assertTrue(row['inputs_unchanged'], row)
        self.assertTrue(row['retained_unchanged'], row)
        self.assertTrue(row['parsed_unchanged'], row)

    def test_mixed_requested_schema_and_allowed_addition_remain_one_way(self):
        for case in load_corpus()['cases']:
            if case['partition'] == 'mixed_schema_echo':
                with self.subTest(case=case['id']):
                    self.assert_mapping(observe(case), case['expected'])

    def test_final_limit_counts_utf8_bytes_at_first_over_limit_byte(self):
        for case in load_corpus()['cases']:
            if case['partition'] == 'utf8_final_boundary':
                for mode in ('exact', 'permitted_null'):
                    with self.subTest(case=case['id'], tool_echo=mode):
                        self.assert_mapping(observe(case, mode), case['expected'])

    def test_echo_witness_needs_both_tools_and_the_added_null(self):
        case = next(c for c in load_corpus()['cases'] if c['id'] == 'c06.echo.mixed_null')
        for index in (0, 1):
            with self.subTest(kept_tool=index):
                # Either single-tool reduction loses the distinguishing mixed case.
                self.assertTrue(wire._tools_echo_equal([case['returned'][index]],
                                                       [case['requested'][index]]))
        unchanged = deepcopy(case['returned'])
        del unchanged[1]['output_schema']
        self.assertEqual(unchanged, case['requested'])
        self.assertTrue(wire._tools_echo_equal(unchanged, case['requested']))

    def test_final_reduction_is_exactly_one_utf8_byte_over_the_limit(self):
        case = next(c for c in load_corpus()['cases'] if c['id'] == 'c06.final.first_byte_over')
        _, response, _, _ = materials(case)
        text = response['output'][0]['content'][0]['text']
        self.assertEqual(len(text.encode('utf-8')), 65537)
        self.assertEqual(text[-1], 'a')
        self.assertEqual(len(text[:-1].encode('utf-8')), 65536)
        self.assertEqual(len(text), 32769)


if __name__ == '__main__':
    unittest.main()
