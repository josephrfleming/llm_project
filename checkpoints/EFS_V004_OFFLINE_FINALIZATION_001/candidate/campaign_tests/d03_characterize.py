"""Independent D03 characterization, never an owner/supervisor receipt.

python3 -B -m campaign_tests.d03_characterize --output work_evidence/D03/<fresh>
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import time
import unittest

from launcher import ROOT, binding
from campaign_tests.run_offline_validation import RecordingResult, flatten, summarize_result
from campaign_tests.test_d03_revision_consistency import OBSERVATIONS

INPUTS = ('launcher/binding.py', 'launcher/authority.py', 'launcher/engine.py',
          'vendor/bridge_v002/efs_bridge/binding.py',
          'campaign_tests/test_d03_revision_consistency.py', 'campaign_tests/d03_characterize.py',
          'campaign_tests/run_offline_validation.py', 'protocol/LAUNCHER_TEST_PLAN.json', 'SOURCE_LOCK.json')


def run(output):
    out = Path(output).resolve()
    if not out.is_relative_to((ROOT / 'work_evidence/D03').resolve()):
        raise ValueError('D03_OUTPUT_MUST_BE_UNDER_WORK_EVIDENCE_D03')
    out.mkdir(parents=True, exist_ok=False)
    started = datetime.now(timezone.utc).isoformat()
    clock = time.monotonic()
    before = binding.check_source()
    hashes = {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in INPUTS}
    OBSERVATIONS.clear()
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromName(name) for name in (
        'campaign_tests.test_d03_revision_consistency', 'campaign_tests.test_v004_lock_audit'))
    ids = [test.id() for test in flatten(suite)]
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2, resultclass=RecordingResult).run(suite)
    summary, methods = summarize_result(result, ids)
    # Preserve method/subtest failures before post-run source validation.
    (out / 'tests.log').write_text(stream.getvalue())
    record = {'test_summary': summary, 'outcomes': methods,
              'subtests': result.subtests, 'fixture_outcomes': result.fixture_outcomes,
              'observations': OBSERVATIONS, 'input_sha256': hashes}
    (out / 'TEST_RECORD.json').write_text(json.dumps(record, indent=2, sort_keys=True) + '\n')
    after = binding.check_source()
    unchanged = before == after and hashes == {
        p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in INPUTS}
    report = {
        'schema': 'efs-d03-independent-revision-characterization/1', 'task_id': 'D03', 'worker': 21,
        'provenance': 'WORKER_GENERATED_SYNTHETIC_NOT_SUPERVISOR_OR_OWNER_RECEIPT',
        'started_utc': started, 'elapsed_seconds': time.monotonic() - clock,
        'hypothesis': 'Coherent ordinary candidate revisions change the source pin, invalidate old receipts/contracts/manifests and remain distinct from dependency or immutable-baseline corruption. Structural validators alone are not current-source or source-lock validation.',
        'oracle': 'Independently encoded SHA256 values, fixed expected error codes, three-by-three revision matrices and read-only exact inventory comparison with the supplied original V003 reference. All mutations are in memory.',
        'source': before, 'source_unchanged': unchanged, 'input_sha256': hashes,
        'test_summary': summary, 'outcomes': methods, 'subtests': result.subtests,
        'fixture_outcomes': result.fixture_outcomes,
        'observation_partitions': dict(Counter(r['partition'] for r in OBSERVATIONS)),
        'findings': [
            'Stale candidate locks reject same-size digest edits, size edits, additions and deletions. Coherently regenerated locks accept these synthetic candidate revisions; the lock is a consistency boundary, not independent authorization.',
            'Active bridge digest damage, accepted-009 damage and frozen-v2 damage reject with separate dependency/baseline errors before ordinary candidate source-lock reconciliation. No protected bytes were changed.',
            'Original launcher tests, bridge tests, checkpoint and entire baseline_009 are compared byte-for-byte by size/SHA256 inventory with the supplied read-only V003 reference.',
            'Manifest replay rejects all cross-revision inventory mismatches, stale external pins, internal source-pin inconsistency, false baseline pins, old versions and an unapproved extra null field.',
            'A manifest matching a synthetic current inventory passes Reduction even if the separate source lock is stale. Reduction does not call check_source and must not be described as lock validation.',
            'validate_contract checks structure, identity and specification, but does not itself compare the source hash to current code. Controller.current rejects cross-revision source pins, stale external pins and a mismatched synthetic host.',
            'Synthetic receipt controls require the current source pin, current plan digest, exact method identities and current version. A locally authored passing-shaped receipt is not evidence that those tests executed.'
        ],
        'limits': [
            'Independent D03 characterization only; I02 completion is not required. Selected test success is not full-suite, integration or release acceptance, independent signoff or live readiness.',
            'No production state, real host identity, credentials, model observations, transport, engine.run or launcher transition is used. Controller.current reads only an in-memory synthetic contract.',
            'The source lock is locally rewritable. A consistent wholesale rewrite is not cryptographically authenticated by these checks. Structural contract validation and matching synthetic receipt controls confer no authority.',
            'No filesystem-race, concurrent-writer or adversarial same-UID integrity guarantee is claimed. Historical evidence and excluded archival tests are not reclassified as new acceptance.'
        ],
        'new_provider_requests': 0, 'integration_acceptance': False, 'release_acceptance': False,
        'independent_review': False, 'live_ready': False,
        'successful': summary['successful'] and unchanged and bool(OBSERVATIONS)
    }
    (out / 'RESULTS.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({k: report[k] for k in (
        'task_id', 'test_summary', 'observation_partitions', 'source_unchanged', 'successful')}, indent=2))
    return 0 if report['successful'] else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    raise SystemExit(run(parser.parse_args().output))
