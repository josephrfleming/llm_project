"""Reproduce D01 storage-only interruption evidence in a fresh directory.

python3 -B -m campaign_tests.d01_characterize --output work_evidence/D01/<fresh>
No engine, production transition, host identity, or transport is constructed.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import sys
import time
import unittest

from launcher import ROOT, binding
from campaign_tests.run_offline_validation import RecordingResult, flatten, summarize_result
from campaign_tests.test_d01_journal_interruptions import OBSERVATIONS

INPUTS = ('launcher/storage.py', 'vendor/bridge_v002/efs_bridge/storage.py',
          'vendor/bridge_v002/bridge_tests/test_storage.py',
          'campaign_tests/test_d01_journal_interruptions.py',
          'campaign_tests/d01_journal_probe.py', 'campaign_tests/d01_characterize.py',
          'protocol/LAUNCHER_TEST_PLAN.json', 'SOURCE_LOCK.json')


def run(output, *, worker=None):
    out = Path(output).resolve()
    if not out.is_relative_to((ROOT / 'work_evidence/D01').resolve()):
        raise ValueError('D01_EVIDENCE_OUTPUT_MUST_BE_UNDER_WORK_EVIDENCE_D01')
    out.mkdir(parents=True, exist_ok=False)
    source = binding.check_source()
    inputs = {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in INPUTS}
    OBSERVATIONS.clear()
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromName(name) for name in (
        'campaign_tests.test_d01_journal_interruptions', 'bridge_tests.test_storage'))
    ids = [test.id() for test in flatten(suite)]
    stream = io.StringIO()
    started = datetime.now(timezone.utc).isoformat()
    clock = time.monotonic()
    result = unittest.TextTestRunner(stream=stream, verbosity=2,
                                     resultclass=RecordingResult).run(suite)
    elapsed = time.monotonic() - clock
    # Preserve method/subtest failures before subsequent source checks.
    summary, methods = summarize_result(result, ids)
    (out / 'tests.log').write_text(stream.getvalue())
    (out / 'TEST_RECORD.json').write_text(json.dumps({
        'test_summary': summary, 'outcomes': methods, 'subtests': result.subtests,
        'fixture_outcomes': result.fixture_outcomes, 'observations': OBSERVATIONS,
        'input_sha256': inputs}, indent=2, sort_keys=True) + '\n')
    after = binding.check_source()
    inputs_unchanged = inputs == {
        p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in INPUTS}
    counts = Counter(row['partition'] for row in OBSERVATIONS)
    report = {
        'schema': 'efs-d01-independent-journal-characterization/1',
        'task_id': 'D01', 'worker': worker,
        'provenance': 'WORKER_GENERATED_SYNTHETIC_NOT_SUPERVISOR_OR_OWNER_RECEIPT',
        'started_utc': started, 'elapsed_seconds': elapsed,
        'hypothesis': 'Both recovered Journal implementations preserve the visible valid LF-framed prefix at declared write/sync boundaries, omit unframed tails, close and poison failed writers, and never overwrite an interrupted journal.',
        'oracle': 'Fixed syscall schedules with abrupt os._exit(73); independently assembled event bytes, explicit expected prefix lengths and trace order; repeated read_journal must preserve bytes. Exception schedules separately assert closed descriptors and unadvanced writer metadata.',
        'source': source, 'source_unchanged': source == after and inputs_unchanged,
        'input_sha256': inputs, 'test_summary': summary, 'outcomes': methods,
        'subtests': result.subtests, 'fixture_outcomes': result.fixture_outcomes,
        'd01_method_count': sum(t.startswith('campaign_tests.test_d01_') for t in ids),
        'original_storage_method_count': sum(t.startswith('bridge_tests.test_storage.') for t in ids),
        'observation_partitions': dict(counts), 'observations': OBSERVATIONS,
        'findings': [
            'Process interruption before creation leaves no file; interrupted creation after open leaves an exclusive empty file. Parent-directory sync is a distinct creation durability boundary.',
            'A 19-byte append prefix and a whole JSON body without LF remain tails and are excluded from replay; the prior complete event remains readable.',
            'A complete LF-framed event is readable before fsync returns and before append acknowledgment. read_journal event visibility must not be interpreted as proof of fsync success.',
            'After fsync returns but before append returns, the second event is readable while writer sequence remains at the first event. Append acknowledgment and readable record count are different observations.',
            'Injected I/O errors and BaseException interruptions leave the writer poisoned and descriptor closed; retries fail without altering visible bytes.',
            'Short writes complete the full LF frame before the single append fsync. No production source repair was indicated by this bounded matrix.'
        ],
        'limits': [
            'These are process exits and injected errors on disposable synthetic files, not machine resets, media failures or actual power-loss experiments.',
            'Before successful file fsync, complete visible records may be lost on power failure; this test cannot measure that loss. Before parent fsync, pathname persistence is unconfirmed.',
            'Successful fsync is observed at the syscall boundary, conditional on the operating system/filesystem contract; hardware persistence is untested.',
            'read_journal reports framing/hash-chain validity and tail bytes, not an independent durable-commit attestation.',
            'No engine workflow, checkpoint/COMPLETE export integration, production launcher transition, authority store, real dispatch or model call is exercised.',
            'D01 characterization does not require or certify I02 acceptance. Integration/release acceptance, independent signoff and live readiness remain unclaimed.'
        ],
        'new_provider_requests': 0, 'integration_acceptance': False,
        'release_acceptance': False, 'independent_review': False, 'live_ready': False,
        'successful': summary['successful'] and source == after and inputs_unchanged
                      and counts == {'actual_process_exit': 24, 'exception_cleanup': 16,
                                     'creation_sync_error': 4, 'short_write_control': 2}
    }
    (out / 'RESULTS.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({k: report[k] for k in (
        'task_id', 'test_summary', 'observation_partitions', 'source_unchanged', 'successful')}, indent=2))
    return 0 if report['successful'] else 1


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--worker', type=int)
    args = parser.parse_args()
    raise SystemExit(run(args.output, worker=args.worker))
