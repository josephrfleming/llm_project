"""Record C04 synthetic characterization in a fresh, source-bound evidence path.

python3 -B -m campaign_tests.c04_characterize --output work_evidence/C04/<fresh>
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import sys
import unittest

from launcher import ROOT, binding
from campaign_tests.run_offline_validation import RecordingResult, flatten, summarize_result
from campaign_tests import test_c04_response_paths as subject
from campaign_tests.c04_response_corpus import CASES, ECHO_MODES, PIPELINE_IDS


def run(output):
    out = Path(output).resolve()
    if not out.is_relative_to((ROOT / 'work_evidence/C04').resolve()):
        raise ValueError('C04_EVIDENCE_OUTPUT_MUST_BE_UNDER_WORK_EVIDENCE_C04')
    out.mkdir(parents=True, exist_ok=False)
    before = binding.check_source()
    subject.EVIDENCE_TRIAL_ROOT = out / 'synthetic-trials'
    subject.OBSERVATIONS.clear()
    suite = unittest.defaultTestLoader.loadTestsFromModule(subject)
    ids = [t.id() for t in flatten(suite)]
    stream = io.StringIO()
    try:
        result = unittest.TextTestRunner(stream=stream, verbosity=2,
                                         resultclass=RecordingResult).run(suite)
    finally:
        (out / 'tests.log').write_text(stream.getvalue())
        subject.EVIDENCE_TRIAL_ROOT = None
    summary, methods = summarize_result(result, ids)
    after = binding.check_source()
    inputs = ('vendor/bridge_v002/efs_bridge/wire.py',
              'vendor/bridge_v002/efs_bridge/engine.py', 'launcher/engine.py',
              'vendor/bridge_v002/efs_bridge/fixtures.py',
              'campaign_tests/c04_response_corpus.py',
              'campaign_tests/test_c04_response_paths.py', 'campaign_tests/c04_characterize.py',
              'protocol/LAUNCHER_TEST_PLAN.json', 'SOURCE_LOCK.json')
    report = {
        'schema': 'efs-c04-independent-characterization/1', 'task_id': 'C04', 'worker': 16,
        'provenance': 'WORKER_GENERATED_NOT_SUPERVISOR_OR_OWNER_RECEIPT',
        'recorded_utc': datetime.now(timezone.utc).isoformat(),
        'hypothesis': 'Recovered adverse-response classifications halt synthetic execution without retry or success, suppress same-response effects, and retain earlier committed mock effects.',
        'oracle': 'Named finite partitions specify terminal outcomes independently; exact dispatch/receipt/final counts and an unused valid later reply detect retries or false workflow success.',
        'source': before, 'source_unchanged': before == after,
        'input_sha256': {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in inputs},
        'cases': len(CASES), 'partitions': dict(Counter(c['partition'] for c in CASES)),
        'echo_modes': ECHO_MODES, 'pipeline_case_ids': PIPELINE_IDS,
        'test_summary': summary, 'outcomes': methods, 'subtests': result.subtests,
        'fixture_outcomes': result.fixture_outcomes,
        'observations': subject.OBSERVATIONS,
        'observation_lanes': dict(Counter(r['lane'] for r in subject.OBSERVATIONS)),
        'limits': [
            'Bounded deterministic authored HTTP fixtures, not provider behavior or exhaustive error-shape coverage.',
            'Launcher terminal calculation is exercised as a pure function with minimal synthetic state; no launcher run or production transition is invoked.',
            'Only the bridge literal-transport fixture path executes synthetic workflows. This does not validate launcher/HTTPS integration.',
            'Artifact status COMPLETE can coexist with terminal HALTED; successful journal persistence does not imply workflow success.',
            'Refusal classification accepts minimal refusal payloads and suppresses calls; this is a safety stop, not schema or success acceptance.',
            'HTTP error and uncertain transport paths do not parse body usage; unresolved accounting stays explicit. Synthetic complete provider errors may carry confirmed fixture usage.',
            'Same-response invalid items can take precedence over REFUSAL, but neither classification authorizes tool effects.',
            'No I02 acceptance, full-suite/release acceptance, independent signoff, or live readiness is claimed.'],
        'new_provider_requests': 0, 'integration_acceptance': False,
        'release_acceptance': False, 'independent_review': False, 'live_ready': False,
        'successful': summary['successful'] and before == after,
    }
    (out / 'RESULTS.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ('cases', 'observation_lanes', 'test_summary', 'successful')}, indent=2))
    return 0 if report['successful'] else 1


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    raise SystemExit(run(parser.parse_args().output))
