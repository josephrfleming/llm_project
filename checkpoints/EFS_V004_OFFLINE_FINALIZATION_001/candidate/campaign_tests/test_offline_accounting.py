"""I04 synthetic runner regressions; inner failures are intentional fixtures."""
import copy
import io
import json
import unittest

from launcher import ROOT
from campaign_tests.run_offline_validation import (
    RecordingResult, flatten, reconcile_ids, select_tests, summarize_result)


def execute(case, **kwargs):
    tests = list(flatten(unittest.defaultTestLoader.loadTestsFromTestCase(case)))
    ids = [t.id() for t in tests]
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, resultclass=RecordingResult,
                                     **kwargs).run(unittest.TestSuite(tests))
    summary, rows = summarize_result(result, ids)
    return result, summary, rows


class OfflineAccountingTests(unittest.TestCase):
    def test_failed_subtest_retains_one_failed_parent_and_all_children(self):
        class Synthetic(unittest.TestCase):
            def test_mixed(self):
                for value in (0, 1, 2, 0):
                    with self.subTest(value=value):
                        self.assertEqual(value, 0)
        result, summary, rows = execute(Synthetic)
        self.assertFalse(summary['successful'])
        self.assertEqual(summary['tests_run'], 1)
        self.assertEqual(summary['failures'], 1)
        self.assertEqual(summary['unittest_counts']['failures'], 2)
        self.assertEqual([r['outcome'] for r in rows], ['FAIL'])
        self.assertEqual([r['outcome'] for r in result.subtests],
                         ['PASS', 'FAIL', 'FAIL', 'PASS'])
        self.assertEqual({r['method_id'] for r in result.subtests}, {rows[0]['id']})
        self.assertEqual([r['index'] for r in result.subtests], [1, 2, 3, 4])

    def test_subtest_error_dominates_failure_without_losing_either(self):
        class Synthetic(unittest.TestCase):
            def test_mixed(self):
                with self.subTest(value='failure'):
                    self.fail('synthetic assertion')
                with self.subTest(value='error'):
                    raise ValueError('synthetic error')
        result, summary, rows = execute(Synthetic)
        self.assertEqual([r['outcome'] for r in rows], ['ERROR'])
        self.assertEqual([r['outcome'] for r in result.subtests], ['FAIL', 'ERROR'])
        self.assertEqual([e['outcome'] for e in rows[0]['events']], ['FAIL', 'ERROR'])
        self.assertEqual((summary['failures'], summary['errors']), (0, 1))
        self.assertEqual(summary['unittest_counts'], {'failures': 1, 'errors': 1, 'skips': 0})

    def test_body_failure_and_teardown_error_have_one_terminal_row(self):
        class Synthetic(unittest.TestCase):
            def test_failure(self):
                self.fail('synthetic body')
            def tearDown(self):
                raise RuntimeError('synthetic teardown')
        _, summary, rows = execute(Synthetic)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['outcome'], 'ERROR')
        self.assertEqual([e['outcome'] for e in rows[0]['events']], ['FAIL', 'ERROR'])
        self.assertFalse(summary['successful'])

    def test_method_and_subtest_skips_remain_separate(self):
        class Synthetic(unittest.TestCase):
            @unittest.skip('synthetic whole method')
            def test_method_skip(self):
                pass
            def test_subtest_skip(self):
                with self.subTest(value='skipped'):
                    self.skipTest('synthetic child')
                with self.subTest(value='passed'):
                    pass
        result, summary, rows = execute(Synthetic)
        self.assertTrue(summary['successful'])
        self.assertEqual([r['outcome'] for r in rows], ['SKIP', 'SKIP'])
        self.assertEqual(summary['skips'], 2)
        self.assertEqual(summary['subtests_run'], 2)
        self.assertEqual([r['outcome'] for r in result.subtests], ['SKIP', 'PASS'])
        self.assertEqual(result.subtests[0]['reason'], 'synthetic child')

    def test_expected_and_unexpected_success_are_not_ordinary_passes(self):
        class Synthetic(unittest.TestCase):
            @unittest.expectedFailure
            def test_expected(self):
                self.fail('synthetic expected assertion')
            @unittest.expectedFailure
            def test_unexpected(self):
                pass
        _, summary, rows = execute(Synthetic)
        self.assertEqual([r['outcome'] for r in rows], ['XFAIL', 'XPASS'])
        self.assertEqual(summary['expected_failures'], 1)
        self.assertEqual(summary['unexpected_successes'], 1)
        self.assertFalse(summary['successful'])

    def test_class_fixture_error_preserves_unstarted_methods(self):
        class Synthetic(unittest.TestCase):
            @classmethod
            def setUpClass(cls):
                raise RuntimeError('synthetic class fixture')
            def test_first(self):
                pass
            def test_second(self):
                pass
        result, summary, rows = execute(Synthetic)
        self.assertEqual(summary['tests_run'], 0)
        self.assertEqual(summary['not_run'], 2)
        self.assertEqual([r['outcome'] for r in rows], ['NOT_RUN', 'NOT_RUN'])
        self.assertEqual(len(result.fixture_outcomes), 1)
        self.assertEqual(result.fixture_outcomes[0]['outcome'], 'ERROR')
        self.assertFalse(summary['successful'])

    def test_failfast_does_not_invent_success_for_unstarted_methods(self):
        class Synthetic(unittest.TestCase):
            def test_first(self):
                self.fail('synthetic failfast')
            def test_second(self):
                pass
        _, summary, rows = execute(Synthetic, failfast=True)
        self.assertEqual([r['outcome'] for r in rows], ['FAIL', 'NOT_RUN'])
        self.assertEqual(summary['tests_run'], 1)
        self.assertFalse(summary['successful'])

    def test_successful_subtests_count_as_one_method(self):
        class Synthetic(unittest.TestCase):
            def test_pass(self):
                for value in (0, 0):
                    with self.subTest(value=value):
                        pass
        result, summary, rows = execute(Synthetic)
        self.assertTrue(summary['successful'])
        self.assertEqual(summary['tests_run'], 1)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['outcome'], 'PASS')
        self.assertEqual(len(result.subtests), 2)
        self.assertEqual(result.subtests[0]['id'], result.subtests[1]['id'])
        self.assertNotEqual(result.subtests[0]['index'], result.subtests[1]['index'])

    def test_plan_rejects_missing_extra_and_duplicate_ids(self):
        for actual, expected in ((['a'], ['a', 'b']), (['a', 'b'], ['a']),
                                 (['a', 'a'], ['a']), (['a'], ['a', 'a'])):
            with self.subTest(actual=actual, expected=expected):
                with self.assertRaisesRegex(ValueError, '^TEST_PLAN_MISMATCH:synthetic$'):
                    reconcile_ids('synthetic', actual, expected)

    def test_plan_selection_preserves_original_partition_and_replacements(self):
        plan = json.loads((ROOT/'protocol/LAUNCHER_TEST_PLAN.json').read_text())
        # Identical test IDs and ordering are retained independently of case bodies.
        class Identity:
            def __init__(self, identity):
                self.identity = identity
            def id(self):
                return self.identity
        launcher = [Identity(i) for i in plan['original_test_ids']]
        campaign = [Identity(i) for i in plan['campaign_test_ids']]
        bridge_plan = {'test_ids': ['synthetic.bridge.test']}
        bridge = [Identity('synthetic.bridge.test')]
        selected = select_tests(launcher, bridge, campaign, plan, bridge_plan)
        self.assertEqual([t.id() for t in selected], plan['test_ids'])
        self.assertEqual(len(plan['applicability']['excluded_original_methods']), 7)
        for mutation in ('bridge', 'original', 'partition', 'replacement', 'campaign'):
            changed = copy.deepcopy(plan)
            original, retained, added = launcher, bridge, campaign
            if mutation == 'bridge':
                retained = []
            elif mutation == 'original':
                original = launcher[:-1]
            elif mutation == 'partition':
                changed['test_ids'] = changed['test_ids'][1:]
            elif mutation == 'replacement':
                changed['applicability']['excluded_original_methods'][0]['replacement_id'] = 'missing'
            else:
                added = campaign[:-1]
            with self.subTest(mutation=mutation):
                with self.assertRaisesRegex(ValueError, '^TEST_PLAN_MISMATCH:'):
                    select_tests(original, retained, added, changed, bridge_plan)

    def test_original_exclusions_match_recovered_plan_partition(self):
        name = 'protocol/LAUNCHER_TEST_PLAN.json'
        current = json.loads((ROOT/name).read_text())
        # The reference is V003; the seven exclusions were introduced in the
        # recovered V004 plan, whose original IDs are independently pinned here.
        excluded = current['applicability']['excluded_original_methods']
        expected = {
            'launcher_tests.test_f01_f03.RepairScopeTests.test_unchanged_experiment_functions_and_authority_namespace',
            'launcher_tests.test_f01_f03.RepairScopeTests.test_original_source_archive_and_reviewer_evidence_preserved',
            'launcher_tests.test_f01_f03.RepairScopeTests.test_original_launcher_tests_retained_with_declared_poll_fixture',
            'launcher_tests.test_f01_f03.RepairScopeTests.test_original_v001_receipt_rejected_by_new_source_and_version',
            'launcher_tests.test_f02_r1.PreservationAndInputTests.test_entire_active_vendor_matches_v002_locked_bytes',
            'launcher_tests.test_f02_r1.PreservationAndInputTests.test_parent_protection_function_unchanged_from_v002',
            'launcher_tests.test_f02_r1.PreservationAndInputTests.test_complete_v002_owner_receipt_cannot_certify_v003'}
        self.assertEqual({r['original_id'] for r in excluded}, expected)
        self.assertFalse(expected & set(current['test_ids']))
        self.assertEqual(set(current['test_ids']) | expected, set(current['original_test_ids']))
        self.assertTrue(all(r['reason'] and r['replacement_id'] in current['campaign_test_ids']
                            for r in excluded))
