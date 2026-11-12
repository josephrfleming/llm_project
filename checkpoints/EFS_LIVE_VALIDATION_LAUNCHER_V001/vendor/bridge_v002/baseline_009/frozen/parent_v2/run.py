#!/usr/bin/env python3
"""Offline EFS answer evaluator revision. No run/execute/provider operation exists."""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from efs_answer_v2.common import RevisionError, require, read_bytes, strict_json, sha, digest, new_directory, write_json
from efs_answer_v2.contract import FIELDS, VERSION, public_contract
from efs_answer_v2.evaluator import evaluate

BLOCKED_EVENTS = []
def offline_guard(event, args):
    if event.startswith('socket.') or event in ('subprocess.Popen', 'os.system', 'os.exec', 'os.posix_spawn', 'os.fork', 'pty.spawn'):
        BLOCKED_EVENTS.append(event)
        raise RevisionError('OFFLINE_OPERATION_BLOCKED')


def verify_inventory():
    inv = strict_json(read_bytes(ROOT/'PACKAGE_INVENTORY.json'))
    require(inv['artifact'] == 'EFS_ANSWER_EVALUATOR_V002' and inv['version'] == VERSION, 'PACKAGE_IDENTITY')
    expected = inv['files']
    actual = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob('*') if p.is_file()
              and p.name != 'PACKAGE_INVENTORY.json' and '__pycache__' not in p.parts}
    require(actual == set(expected), 'PACKAGE_MEMBERS_CHANGED')
    for relative, pin in expected.items():
        require(not Path(relative).is_absolute() and '..' not in Path(relative).parts, 'PACKAGE_MEMBER_PATH')
        raw = read_bytes(ROOT/relative, 4*1024*1024)
        require(len(raw) == pin['bytes'] and sha(raw) == pin['sha256'], 'PACKAGE_SOURCE_CHANGED')
    return digest(inv)


class RecordedResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs); self.rows = []
    def addSuccess(self, test):
        super().addSuccess(test); self.rows.append({'id': test.id(), 'outcome': 'PASS'})
    def addFailure(self, test, err):
        super().addFailure(test, err); self.rows.append({'id': test.id(), 'outcome': 'FAIL'})
    def addError(self, test, err):
        super().addError(test, err); self.rows.append({'id': test.id(), 'outcome': 'ERROR'})
    def addSkip(self, test, reason):
        super().addSkip(test, reason); self.rows.append({'id': test.id(), 'outcome': 'SKIPPED'})
    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is not None:
            self.rows.append({'id': test.id(), 'outcome': 'SUBTEST_FAILURE'})


def verification(out, package_hash):
    from tests.test_evaluator import ContractTests, CitationTests, EvidenceTests, IntegrityTests
    start = datetime.now(timezone.utc).isoformat()
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c)
        for c in (ContractTests, CitationTests, EvidenceTests, IntegrityTests))
    expected = strict_json(read_bytes(ROOT/'protocol/TEST_PLAN.json'))['test_ids']
    log = io.StringIO()
    result = unittest.TextTestRunner(stream=log, verbosity=2, resultclass=RecordedResult).run(suite)
    # Bind the evidence to the same sources before and after the unit tests.
    unchanged = verify_inventory() == package_hash
    pass_ids = [x['id'] for x in result.rows if x['outcome'] == 'PASS']
    passed = (result.wasSuccessful() and not result.skipped and result.testsRun == len(expected)
              and len(pass_ids) == len(set(pass_ids)) == len(expected) and set(pass_ids) == set(expected) and unchanged)
    receipt = {'schema': 'efs-answer-evaluator-offline-verification/2', 'artifact': 'EFS_ANSWER_EVALUATOR_V002',
        'version': VERSION, 'label': 'SYNTHETIC_OFFLINE_SOFTWARE_TESTS_NOT_EMPIRICAL_RESULTS',
        'started_utc': start, 'finished_utc': datetime.now(timezone.utc).isoformat(),
        'package_inventory_sha256': package_hash, 'source_unchanged': unchanged,
        'passed': passed, 'tests_run': result.testsRun, 'failures': len(result.failures),
        'errors': len(result.errors), 'skipped': len(result.skipped), 'outcomes': result.rows,
        'environment': {'python': sys.version.split()[0], 'implementation': sys.implementation.name,
                        'executable': sys.executable, 'isolated': bool(sys.flags.isolated),
                        'dont_write_bytecode': bool(sys.dont_write_bytecode)},
        'new_provider_requests': 0, 'original_study_files_opened': 0,
        'original_study_scores_changed': False, 'reservations_released': False,
        'network_guard': 'Python audit-hook guard; not OS isolation or independent attestation.',
        'blocked_runtime_events': list(BLOCKED_EVENTS)}
    write_json(out/'OFFLINE_VERIFICATION.json', receipt)
    write_json(out/'PUBLIC_CONTRACTS.json', {q: public_contract(q) for q in FIELDS})
    print('STATUS:', 'OFFLINE_VERIFICATION_PASSED' if passed else 'OFFLINE_VERIFICATION_FAILED')
    print('TESTS:', result.testsRun, 'FAILURES:', len(result.failures), 'ERRORS:', len(result.errors))
    print('UPLOAD_THIS_JSON:', out/'OFFLINE_VERIFICATION.json')
    if not passed:
        print(log.getvalue())
    return 0 if passed else 1


def main(argv=None):
    require(sys.version_info >= (3, 11), 'PYTHON_3_11_OR_NEWER_REQUIRED')
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, 'USE_PYTHON_I_B_WITHOUT_OPTIMIZATION')
    sys.addaudithook(offline_guard)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('verify', help='Run the small synthetic offline test suite; create a new receipt directory.')
    p.add_argument('--output', required=True)
    p = sub.add_parser('contract', help='Print the case-independent public v2 contract.')
    p.add_argument('--question', choices=tuple(FIELDS), required=True)
    p = sub.add_parser('evaluate', help='Evaluate one explicitly supplied v2 finding; no automatic legacy regrading.')
    p.add_argument('--question', choices=tuple(FIELDS), required=True)
    p.add_argument('--disclosure', required=True)
    p.add_argument('--finding', required=True)
    p.add_argument('--output', required=True)
    args = parser.parse_args(argv)
    package_hash = verify_inventory()
    if args.command == 'contract':
        print(json.dumps(public_contract(args.question), indent=2, sort_keys=True)); return 0
    if args.command == 'verify':
        return verification(new_directory(args.output), package_hash)
    disclosure_raw, finding_raw = read_bytes(args.disclosure), read_bytes(args.finding, 32768)
    disclosure = strict_json(disclosure_raw)
    try:
        supplied = strict_json(finding_raw)
    except RevisionError as exc:
        # Parse rejection is an observation, not a silent dropped model response.
        supplied = None; parse_error = str(exc)
    else:
        parse_error = None
    report = evaluate(disclosure, args.question, supplied)
    report.update(package_inventory_sha256=package_hash,
                  input_file_sha256={'disclosure': sha(disclosure_raw), 'finding': sha(finding_raw)},
                  parse_error=parse_error)
    require(verify_inventory() == package_hash, 'PACKAGE_CHANGED_DURING_EVALUATION')
    out = new_directory(args.output)
    write_json(out/'ASSESSMENT.json', report)
    print('STATUS: OFFLINE_ASSESSMENT_WRITTEN')
    print('REPORT:', out/'ASSESSMENT.json')
    return 0

if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except RevisionError as exc:
        print('REVISION_STOPPED:', str(exc), file=sys.stderr); raise SystemExit(2)
    except (OSError, KeyError, TypeError, ValueError, RecursionError, OverflowError):
        print('REVISION_STOPPED: INVALID_INPUT_OR_IO', file=sys.stderr); raise SystemExit(2)
