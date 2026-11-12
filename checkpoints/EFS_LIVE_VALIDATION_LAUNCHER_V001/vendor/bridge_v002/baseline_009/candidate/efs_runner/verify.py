"""Exact test-plan reconciliation and source-bound offline evidence."""
import io
import sys
import unittest
from datetime import datetime, timezone
from . import ROOT, LABEL
from .integrity import inventory, baseline_pin, new_directory, write_json, write_exclusive
from efs_integration.common import load_json, digest

class RecordedResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.rows = []
        self.current = None
        self.status = 'PASS'
        self.subtests = []
    def startTest(self, test):
        super().startTest(test)
        self.current = test.id(); self.status = 'PASS'; self.subtests = []
    def addFailure(self, test, err):
        super().addFailure(test, err); self.status = 'FAIL'
    def addError(self, test, err):
        super().addError(test, err); self.status = 'ERROR'
    def addSkip(self, test, reason):
        super().addSkip(test, reason); self.status = 'SKIPPED'
    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err); self.status = 'FAIL'
    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test); self.status = 'FAIL'
    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err:
            status = 'FAIL' if issubclass(err[0], test.failureException) else 'ERROR'
            if self.status != 'ERROR':
                self.status = status
            self.subtests.append({'id': str(subtest), 'outcome': status})
    def stopTest(self, test):
        row = {'id': test.id(), 'outcome': self.status}
        if self.subtests:
            row['subtests'] = self.subtests
        self.rows.append(row)
        super().stopTest(test)

def verify(output):
    start = datetime.now(timezone.utc).isoformat()
    baseline = baseline_pin()
    source = inventory(ROOT)
    out = new_directory(output)
    plan = load_json((ROOT / 'TEST_PLAN.json').read_bytes())
    stream = io.StringIO()
    from runner_tests import support
    support.EVIDENCE_ROOT = new_directory(out / 'PRIVATE')
    support.FAULTS.clear()
    suite = unittest.defaultTestLoader.discover(str(ROOT / 'runner_tests'), pattern='test_*.py', top_level_dir=str(ROOT))
    result = unittest.TextTestRunner(stream=stream, verbosity=2, resultclass=RecordedResult).run(suite)
    support.EVIDENCE_ROOT = None
    ids = [r['id'] for r in result.rows]
    unchanged = inventory(ROOT) == source and baseline_pin() == baseline
    categories = ('wire','durability','recovery','fault_injection','reporting','boundaries')
    plan_ok = (type(plan['test_ids']) is list and len(plan['test_ids']) == len(set(plan['test_ids'])) and
               all(plan['categories'].get(c) and set(plan['categories'][c]) <= set(plan['test_ids']) for c in categories))
    passed = bool(plan_ok and result.wasSuccessful() and unchanged and
                  len(ids) == len(set(ids)) == len(plan['test_ids']) == result.testsRun and
                  set(ids) == set(plan['test_ids']) and all(r['outcome'] == 'PASS' for r in result.rows))
    receipt = {'schema': 'efs-runner-candidate-test-results/1', 'label': LABEL, 'passed': passed,
               'tests_run': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),
               'skipped': len(result.skipped), 'outcomes': result.rows,
               'candidate_source_inventory_sha256': digest(source), 'baseline_inventory_sha256': baseline,
               'test_plan_sha256': digest(plan), 'command': [sys.executable, '-I', '-B', str(ROOT / 'run_candidate.py'), 'verify', '--output', str(out)],
               'environment': {'python': sys.version, 'executable': sys.executable, 'isolated': bool(sys.flags.isolated),
                               'dont_write_bytecode': bool(sys.dont_write_bytecode), 'platform': sys.platform},
               'started_utc': start, 'finished_utc': datetime.now(timezone.utc).isoformat(),
               'new_experimental_requests': 0, 'reservations_released': False, 'source_unchanged': unchanged}
    write_json(out / 'CANDIDATE_MANIFEST.json', {'schema': 'efs-runner-source-manifest/1', 'files': source,
               'candidate_source_inventory_sha256': digest(source), 'baseline_inventory_sha256': baseline})
    write_json(out / 'TEST_RESULTS.json', receipt)
    write_json(out / 'TEST_LOG.json', {'text': stream.getvalue()})
    fault_rows = [{'fault':name, 'test_ids':test_ids,
                   'test_outcomes':[row for row in result.rows if row['id'] in test_ids],
                   'observation_indexes':[i for i, item in enumerate(support.FAULTS) if item['test_id'] in test_ids]}
                  for name, test_ids in plan['fault_matrix'].items()]
    write_json(out / 'FAULT_MATRIX.json', {'schema':'efs-runner-fault-evidence/1',
               'candidate_source_inventory_sha256':digest(source),'observations':support.FAULTS,
               'rows':fault_rows,
               'coverage_plan':'docs/FAULT_MATRIX.json',
               'limitations':'Observations distinguish actual process exits, injected storage failures and malformed inputs. Visible bytes after failed fsync do not attest stable storage. See per-row test outcomes and PRIVATE regular artifacts.'})
    exported = new_directory(out / 'SOURCE')
    for name, pin in source.items():
        target = exported / name
        for parent in reversed(target.parents):
            if parent.is_relative_to(exported) and not parent.exists():
                new_directory(parent)
        raw = (ROOT / name).read_bytes()
        from efs_integration.common import sha, require
        require(len(raw) == pin['bytes'] and sha(raw) == pin['sha256'], 'SOURCE_CHANGED_DURING_EXPORT')
        write_exclusive(target, raw)
    from efs_integration.common import require
    require(inventory(exported) == source and inventory(ROOT) == source and baseline_pin() == baseline,
            'SOURCE_EXPORT_MISMATCH')
    write_json(out / 'SOURCE_EXPORT_COMPLETE.json', {'candidate_source_inventory_sha256':digest(source),
               'export_inventory_sha256':digest(inventory(exported)), 'files':len(source),
               'baseline_inventory_sha256':baseline})
    write_json(out / 'ACCEPTANCE_REPORT.json', {'schema':'efs-runner-candidate-acceptance-evidence/1',
               'candidate_source_inventory_sha256':digest(source),'owner_acceptance':False,
               'criteria':load_json((ROOT/'docs/ACCEPTANCE_MATRIX.json').read_bytes())['criteria']})
    write_exclusive(out / 'FINAL_REVIEW.md', ('# Worker review evidence\n\nSource inventory: '+digest(source)+
               '\n\nPARTIAL_CANDIDATE_REVIEW_REQUIRED. This is worker-authored evidence, not independent A16 review. '
               'See SOURCE/docs/CANDIDATE_REVIEW.md for unresolved scope; TEST_RESULTS.json for exact outcomes; '
               'FAULT_MATRIX.json and PRIVATE/ for process-crash evidence. No experimental request or reservation release.\n').encode('ascii'))
    print(stream.getvalue())
    print('PASS' if passed else 'FAIL', out / 'TEST_RESULTS.json')
    return 0 if passed else 1
