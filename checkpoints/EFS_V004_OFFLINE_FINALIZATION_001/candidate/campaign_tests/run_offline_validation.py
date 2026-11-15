"""Run source-only applicable suites with an explicitly synthetic host adapter.

This is worker-generated validation, never a supervisor or owner receipt.
No launcher transition or production host identity lookup is used.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))


def flatten(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from flatten(test)
        else:
            yield test


class RecordingResult(unittest.TextTestResult):
    """One terminal row per started method, with separate linked subtests.

    ERROR dominates FAIL, unexpected success, skip and expected failure. A
    skipped subtest makes its method SKIP unless a stronger outcome occurred.
    unittest's raw failure/error counts include subtests; method counts do not.
    Fixture callbacks outside a method are retained separately, never as passes.
    """
    precedence = {None: -1, 'PASS': 0, 'XFAIL': 1, 'SKIP': 2,
                  'XPASS': 3, 'FAIL': 4, 'ERROR': 5}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.method_rows = []
        self.subtests = []
        self.fixture_outcomes = []
        self._active = None

    def startTest(self, test):
        super().startTest(test)
        self._active = {'id': test.id(), 'outcome': None, 'events': []}

    def _record(self, test, outcome, **details):
        event = {'outcome': outcome, **details}
        if self._active is None:
            self.fixture_outcomes.append({'id': test.id(), **event})
            return
        self._active['events'].append(event)
        if self.precedence[outcome] > self.precedence[self._active['outcome']]:
            self._active['outcome'] = outcome

    def stopTest(self, test):
        if self._active['outcome'] is None:
            self._record(test, 'ERROR', reason='NO_TERMINAL_OUTCOME')
        self.method_rows.append(self._active)
        self._active = None
        super().stopTest(test)

    def _subtest(self, test, subtest, outcome, **details):
        self.subtests.append({'method_id': test.id(), 'id': subtest.id(),
                              'index': len(self.subtests) + 1,
                              'outcome': outcome, **details})
        if outcome != 'PASS':
            self._record(test, outcome, subtest_index=len(self.subtests), **details)

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        outcome = ('PASS' if err is None else
                   'FAIL' if issubclass(err[0], test.failureException) else 'ERROR')
        self._subtest(test, subtest, outcome)

    def addSuccess(self, test):
        super().addSuccess(test)
        self._record(test, 'PASS')

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._record(test, 'FAIL')

    def addError(self, test, err):
        super().addError(test, err)
        self._record(test, 'ERROR')

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        if isinstance(test, unittest.case._SubTest):
            self._subtest(test.test_case, test, 'SKIP', reason=reason)
        else:
            self._record(test, 'SKIP', reason=reason)

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self._record(test, 'XFAIL')

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self._record(test, 'XPASS')


def reconcile_ids(label, actual, expected):
    """Reject missing, extra or duplicate identities, including under python -O."""
    actual, expected = list(actual), list(expected)
    if (len(actual) != len(set(actual)) or len(expected) != len(set(expected))
            or set(actual) != set(expected)):
        raise ValueError('TEST_PLAN_MISMATCH:' + label)


def select_tests(launcher, bridge, campaign, plan, bridge_plan):
    exclusions = plan['applicability']['excluded_original_methods']
    excluded = [r['original_id'] for r in exclusions]
    reconcile_ids('original_launcher', (t.id() for t in launcher), plan['original_test_ids'])
    reconcile_ids('exclusion_partition', plan['original_test_ids'], plan['test_ids'] + excluded)
    replacements = [r['replacement_id'] for r in exclusions]
    if (len(replacements) != len(set(replacements))
            or not set(replacements) <= set(plan['campaign_test_ids'])):
        raise ValueError('TEST_PLAN_MISMATCH:replacements')
    selected = [t for t in launcher if t.id() not in set(excluded)]
    for label, tests, expected in (
            ('launcher', selected, plan['test_ids']),
            ('bridge', bridge, bridge_plan['test_ids']),
            ('campaign', campaign, plan['campaign_test_ids'])):
        reconcile_ids(label, (t.id() for t in tests), expected)
    return selected


def summarize_result(result, expected_ids):
    """Retain planned methods that fixtures/failfast prevented from starting."""
    rows = list(result.method_rows)
    seen = [r['id'] for r in rows]
    if len(seen) != len(set(seen)) or not set(seen) <= set(expected_ids):
        raise ValueError('TEST_RESULT_IDENTITIES_MISMATCH')
    rows.extend({'id': i, 'outcome': 'NOT_RUN', 'events': []}
                for i in expected_ids if i not in set(seen))
    counts = Counter(r['outcome'] for r in rows)
    summary = {'tests_run': result.testsRun, 'planned_methods': len(expected_ids),
               'failures': counts['FAIL'], 'errors': counts['ERROR'],
               'skips': counts['SKIP'], 'not_run': counts['NOT_RUN'],
               'expected_failures': counts['XFAIL'], 'unexpected_successes': counts['XPASS'],
               'subtests_run': len(result.subtests),
               'subtest_outcomes': dict(Counter(r['outcome'] for r in result.subtests)),
               'unittest_counts': {'failures': len(result.failures),
                                   'errors': len(result.errors), 'skips': len(result.skipped)},
               'successful': result.wasSuccessful() and not counts['NOT_RUN']
                             and not counts['ERROR'] and len(seen) == result.testsRun}
    return summary, rows


def run(output):
    out = Path(output).resolve()
    out.mkdir(parents=True, exist_ok=False)
    temp = ROOT/'scratch/worker11-offline-temp'
    temp.mkdir(parents=True, exist_ok=True)
    tempfile.tempdir = str(temp)
    os.environ['TMPDIR'] = str(temp)
    from launcher.offline_guard import install
    guard = install()
    from launcher import authority, binding, VENDOR, VERSION
    plan = json.loads((ROOT/'protocol/LAUNCHER_TEST_PLAN.json').read_bytes())
    bridge_plan = json.loads((VENDOR/'protocol/BRIDGE_TEST_PLAN.json').read_bytes())
    before = binding.check_source()
    synthetic = {'uid':os.getuid(), 'machine_sha256':'0'*64,
                 'boot_id':'00000000-0000-0000-0000-000000000004',
                 'python_executable':str(Path(sys.executable).resolve()),
                 'python_version':sys.version, 'package_path':str(ROOT)}
    rows = []
    subtests = []
    fixture_outcomes = []
    started = datetime.now(timezone.utc).isoformat()
    clock = time.monotonic()
    # Patch before test modules import aliases of host_identity. This adapter
    # does not attest to actual boot identity and cannot confer live authority.
    with patch.object(authority, 'host_identity', return_value=synthetic):
        loader = unittest.TestLoader()
        launcher = list(flatten(loader.discover(str(ROOT/'launcher_tests'), top_level_dir=str(ROOT))))
        bridge = list(flatten(unittest.TestLoader().discover(str(VENDOR/'bridge_tests'), top_level_dir=str(VENDOR))))
        campaign = list(flatten(unittest.TestLoader().discover(str(ROOT/'campaign_tests'), top_level_dir=str(ROOT))))
        selected = select_tests(launcher, bridge, campaign, plan, bridge_plan)
        groups = {}
        for label, tests in (('launcher', selected), ('bridge', bridge), ('campaign', campaign)):
            stream = io.StringIO()
            result = unittest.TextTestRunner(stream=stream, verbosity=2, resultclass=RecordingResult).run(unittest.TestSuite(tests))
            (out/(label+'.log')).write_text(stream.getvalue())
            groups[label], methods = summarize_result(result, [t.id() for t in tests])
            rows.extend(dict(r, group=label) for r in methods)
            subtests.extend(dict(r, group=label) for r in result.subtests)
            fixture_outcomes.extend(dict(r, group=label) for r in result.fixture_outcomes)
    after = binding.check_source()
    report = {'schema':'efs-worker-offline-validation/1', 'version':VERSION,
              'provenance':'WORKER_GENERATED_NOT_SUPERVISOR_OR_OWNER_RECEIPT',
              'started_utc':started, 'finished_utc':datetime.now(timezone.utc).isoformat(),
              'runtime_seconds':time.monotonic()-clock, 'source':before,
              'source_unchanged':before==after, 'groups':groups, 'outcomes':rows,
              'subtests':subtests, 'fixture_outcomes':fixture_outcomes,
              'test_plan_reconciled':True,
              'test_plan_sha256':binding.digest(plan),
              'bridge_test_plan_sha256':binding.digest(bridge_plan),
              'requirement_mappings':plan['requirement_mappings'],
              'exclusions':plan['applicability']['excluded_original_methods'],
              'host_adapter':'EXPLICIT_SYNTHETIC_NO_PRODUCTION_HOST_READ',
              'offline_guard':guard, 'new_provider_requests':0,
              'independent_review':False, 'live_ready':False,
              'successful':all(g['successful'] for g in groups.values()) and before==after}
    (out/'RESULTS.json').write_text(json.dumps(report, sort_keys=True, indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('groups', 'successful', 'source_unchanged', 'runtime_seconds')}, indent=2))
    return 0 if report['successful'] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    return run(parser.parse_args().output)


if __name__ == '__main__':
    raise SystemExit(main())
