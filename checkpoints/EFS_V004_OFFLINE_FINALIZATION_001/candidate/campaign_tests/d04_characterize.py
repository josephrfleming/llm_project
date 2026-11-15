"""D04 bounded independent characterization; never an acceptance receipt.

python3 -B -m campaign_tests.d04_characterize --output work_evidence/D04/<fresh>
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
from campaign_tests.test_d04_single_use import OBSERVATIONS

INPUTS = ('launcher/authority.py', 'launcher/state.py', 'launcher/binding.py',
          'campaign_tests/test_d04_single_use.py', 'campaign_tests/d04_characterize.py',
          'campaign_tests/run_offline_validation.py', 'protocol/LAUNCHER_TEST_PLAN.json', 'SOURCE_LOCK.json')


def run(output):
    out = Path(output).resolve()
    if not out.is_relative_to((ROOT / 'work_evidence/D04').resolve()):
        raise ValueError('D04_OUTPUT_MUST_BE_UNDER_WORK_EVIDENCE_D04')
    out.mkdir(parents=True, exist_ok=False)
    started = datetime.now(timezone.utc).isoformat()
    clock = time.monotonic()
    before = binding.check_source()
    hashes = {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in INPUTS}
    OBSERVATIONS.clear()
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromName(name) for name in (
        'campaign_tests.test_d04_single_use', 'campaign_tests.test_v004_lock_audit'))
    ids = [test.id() for test in flatten(suite)]
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2, resultclass=RecordingResult).run(suite)
    summary, methods = summarize_result(result, ids)
    # Persist real failure logs and method/subtest rows before post-checks.
    (out / 'tests.log').write_text(stream.getvalue())
    (out / 'TEST_RECORD.json').write_text(json.dumps({
        'test_summary': summary, 'outcomes': methods, 'subtests': result.subtests,
        'fixture_outcomes': result.fixture_outcomes, 'observations': OBSERVATIONS,
        'input_sha256': hashes}, indent=2, sort_keys=True) + '\n')
    after = binding.check_source()
    unchanged = before == after and hashes == {
        p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in INPUTS}
    report = {
        'schema': 'efs-d04-independent-single-use-characterization/1', 'task_id': 'D04', 'worker': 22,
        'provenance': 'WORKER_GENERATED_SYNTHETIC_NOT_SUPERVISOR_OR_OWNER_RECEIPT',
        'started_utc': started, 'elapsed_seconds': time.monotonic() - clock,
        'hypothesis': 'In the retained owner-local namespace, visible consumption markers prevent repeat admission. Old grants cannot authorize different contracts, source revisions, readiness records, hosts, boots, exercises or runs. Historical bundle validation is distinct from new admission.',
        'oracle': 'Fixed expected error codes and unchanged-record assertions; authored fixed host/time inputs; actual StateStore O_EXCL with a barrier forcing both consumers past precheck; partial-write and file/directory fsync fault injection.',
        'source': before, 'source_unchanged': unchanged, 'input_sha256': hashes,
        'test_summary': summary, 'outcomes': methods, 'subtests': result.subtests,
        'fixture_outcomes': result.fixture_outcomes,
        'observation_partitions': dict(Counter(r['partition'] for r in OBSERVATIONS)),
        'boundaries': [
            'MemoryStore exercises recovered Controller methods only against authored records. Real StateStore files are newly created private candidate/scratch fixtures and cleaned after each test; no existing namespace is reset.',
            'prepare marker-guard cases stub prior receipt loading/validation solely to reach that guard; these cases do not validate a receipt or claim preparation integration acceptance.',
            'Real host_identity and output-path existence are replaced with explicitly synthetic adapters. No production store, engine run or transport call is permitted.',
            'A complete historical consumed bundle can remain structurally valid. verify_consumed is read-only validation, not permission to reconsume; the retained marker still blocks admission.',
            'The same-UID rollback/copy threat and durability across an actual power loss are outside this local characterization. Fsync exceptions prove marker retention in the current filesystem view, not stable storage.',
            'No I02 acceptance, full-suite acceptance, release approval, owner authorization, process liveness, provider execution or independent signoff is claimed.'
        ],
        'new_provider_requests': 0, 'production_store_used': False, 'live_ready': False,
        'integration_acceptance': False, 'full_suite_acceptance': False,
        'successful': summary['successful'] and unchanged}
    (out / 'RESULTS.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({k: report[k] for k in ('test_summary', 'source_unchanged', 'successful')}, indent=2))
    return 0 if report['successful'] else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True)
    raise SystemExit(run(parser.parse_args().output))
