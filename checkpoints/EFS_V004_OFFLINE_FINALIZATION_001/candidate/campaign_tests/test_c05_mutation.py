"""Check mutation accounting and process isolation without changing an oracle."""
from copy import deepcopy
import hashlib
from pathlib import Path
import tempfile
import unittest

from launcher import ROOT
from efs_bridge import wire
from campaign_tests.c05_mutation import (
    MODULES, MUTANTS, TARGET, classify_trial, evidence_output, execute, mutated_source)


def clean_report():
    return {'source_unchanged': True, 'fixture_outcomes': [], 'test_summary': {
        'errors': 0, 'not_run': 0, 'skips': 0, 'expected_failures': 0,
        'unexpected_successes': 0, 'failures': 0, 'successful': True}}


class C05MutationHarnessTests(unittest.TestCase):
    def test_relative_evidence_path_resolves_before_child_path_accounting(self):
        relative = Path('work_evidence/C05/synthetic-never-created')
        resolved = evidence_output(relative)
        self.assertTrue(resolved.is_absolute())
        self.assertEqual(resolved.relative_to(ROOT), relative)
        self.assertFalse(resolved.exists())
        with self.assertRaisesRegex(ValueError, '^C05_EVIDENCE_OUTPUT_MUST_BE_UNDER_WORK_EVIDENCE_C05$'):
            evidence_output(ROOT / 'scratch/synthetic-not-evidence')

    def test_fixed_catalog_is_bounded_unique_compilable_and_source_only(self):
        source = (ROOT / TARGET).read_text()
        before = hashlib.sha256((ROOT / TARGET).read_bytes()).hexdigest()
        self.assertEqual(len({m['id'] for m in MUTANTS}), len(MUTANTS))
        self.assertGreaterEqual(len(MUTANTS), 20)
        self.assertLessEqual(len(MUTANTS), 32)
        self.assertEqual({m['group'] for m in MUTANTS}, set(MODULES))
        for spec in MUTANTS:
            with self.subTest(mutant=spec['id']):
                self.assertEqual(spec['target_path'], TARGET)
                changed = mutated_source(source, spec)
                self.assertNotEqual(changed, source)
                self.assertEqual(source.count(spec['old']), 1)
                self.assertTrue(spec['partition'])
        self.assertEqual(hashlib.sha256((ROOT / TARGET).read_bytes()).hexdigest(), before)

    def test_stale_duplicate_and_noop_mutations_are_rejected(self):
        spec = deepcopy(MUTANTS[0])
        with self.assertRaisesRegex(ValueError, '^MUTATION_ANCHOR_NOT_UNIQUE:'):
            mutated_source('', spec)
        with self.assertRaisesRegex(ValueError, '^MUTATION_ANCHOR_NOT_UNIQUE:'):
            mutated_source(spec['old'] + '\n' + spec['old'], spec)
        spec.update(old='pass', new='pass')
        with self.assertRaisesRegex(ValueError, '^NO_OP_MUTATION:'):
            mutated_source('pass', spec)

    def test_only_assertion_failures_on_clean_controls_count_as_kills(self):
        report = clean_report()
        self.assertEqual(classify_trial(report, True), 'SURVIVED')
        report['test_summary'].update(failures=1, successful=False)
        self.assertEqual(classify_trial(report, True), 'KILLED')
        self.assertEqual(classify_trial(report, False), 'INVALID_TRIAL')
        for field in ('errors', 'not_run', 'skips', 'expected_failures', 'unexpected_successes'):
            changed = deepcopy(report)
            changed['test_summary'][field] = 1
            with self.subTest(field=field):
                self.assertEqual(classify_trial(changed, True), 'INVALID_TRIAL')
        for field, value in (('source_unchanged', False),
                             ('fixture_outcomes', [{'outcome': 'ERROR'}])):
            changed = deepcopy(report)
            changed[field] = value
            self.assertEqual(classify_trial(changed, True), 'INVALID_TRIAL')

    def test_real_child_mutant_is_killed_and_parent_mapper_stays_pristine(self):
        original_function = wire.classify
        original_source = (ROOT / TARGET).read_bytes()
        base = ROOT / 'scratch/c05-harness'
        base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=base) as directory:
            report = execute('model_pin_disabled', Path(directory) / 'mutant')
            self.assertIsNotNone(report)
            self.assertEqual(classify_trial(report, True), 'KILLED')
            self.assertNotEqual(report['original_sha256'], report['mutant_sha256'])
            self.assertTrue(any(m['outcome'] == 'FAIL' for m in report['methods']))
        self.assertIs(wire.classify, original_function)
        self.assertEqual((ROOT / TARGET).read_bytes(), original_source)
