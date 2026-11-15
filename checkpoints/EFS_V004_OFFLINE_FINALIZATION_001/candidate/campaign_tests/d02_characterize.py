"""D02 independent synthetic characterization; never an acceptance receipt.

python3 -B -m campaign_tests.d02_characterize --output work_evidence/D02/<fresh>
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
from campaign_tests.test_d02_event_sequences import OBSERVATIONS
from campaign_tests.d02_sequence_corpus import frames, storage_events

INPUTS = ('launcher/storage.py', 'launcher/engine.py',
          'vendor/bridge_v002/efs_bridge/storage.py', 'vendor/bridge_v002/efs_bridge/engine.py',
          'vendor/bridge_v002/bridge_tests/test_storage.py',
          'campaign_tests/d02_sequence_corpus.py', 'campaign_tests/test_d02_event_sequences.py',
          'campaign_tests/d02_characterize.py', 'campaign_tests/run_offline_validation.py',
          'protocol/LAUNCHER_TEST_PLAN.json', 'SOURCE_LOCK.json')


def run(output, worker=None):
    out = Path(output).resolve()
    if not out.is_relative_to((ROOT / 'work_evidence/D02').resolve()):
        raise ValueError('D02_EVIDENCE_OUTPUT_MUST_BE_UNDER_WORK_EVIDENCE_D02')
    out.mkdir(parents=True, exist_ok=False)
    before = binding.check_source()
    hashes = {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in INPUTS}
    OBSERVATIONS.clear()
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromName(name) for name in (
        'campaign_tests.test_d02_event_sequences', 'bridge_tests.test_storage',
        'campaign_tests.test_v004_lock_audit'))
    ids = [test.id() for test in flatten(suite)]
    stream = io.StringIO()
    started = datetime.now(timezone.utc).isoformat()
    clock = time.monotonic()
    result = unittest.TextTestRunner(stream=stream, verbosity=2, resultclass=RecordingResult).run(suite)
    elapsed = time.monotonic() - clock
    summary, methods = summarize_result(result, ids)
    # Write failure records before any later binding/report assertion can fail.
    (out / 'tests.log').write_text(stream.getvalue())
    (out / 'TEST_RECORD.json').write_text(json.dumps({
        'test_summary': summary, 'outcomes': methods, 'subtests': result.subtests,
        'fixture_outcomes': result.fixture_outcomes, 'observations': OBSERVATIONS,
        'input_sha256': hashes}, indent=2, sort_keys=True) + '\n')
    (out / 'SYNTHETIC_STORAGE_SEED.jsonl').write_bytes(b''.join(frames(storage_events())))
    after = binding.check_source()
    unchanged = before == after and hashes == {
        p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in INPUTS}
    partitions = dict(Counter(row['partition'] for row in OBSERVATIONS))
    report = {
        'schema': 'efs-d02-independent-event-sequence-characterization/1',
        'task_id': 'D02', 'worker': worker,
        'provenance': 'WORKER_GENERATED_SYNTHETIC_NOT_SUPERVISOR_OR_OWNER_RECEIPT',
        'started_utc': started, 'elapsed_seconds': elapsed,
        'hypothesis': 'Both recovered readers reject unrepaired sequence/hash corruption; pure semantic replay rejects consistently rehashed invalid event order; unended prefixes or stale export pins never produce COMPLETE. Consistently rehashed semantically valid local histories are not independently authenticated.',
        'oracle': 'Stdlib-encoded and independently SHA256-linked synthetic events; exhaustive byte cuts, four-event permutations/subsets and five-event semantic permutations/subsets; fixed HALTED/no-request replay with explicit expected end data. Source validation and path restrictions remain active.',
        'source': before, 'source_unchanged': unchanged, 'input_sha256': hashes,
        'test_summary': summary, 'outcomes': methods,
        'subtests': result.subtests, 'fixture_outcomes': result.fixture_outcomes,
        'd02_methods': [i for i in ids if i.startswith('campaign_tests.test_d02_')],
        'original_storage_methods': [i for i in ids if i.startswith('bridge_tests.test_storage.')],
        'observation_partitions': partitions,
        'findings': [
            'Every byte prefix of the four-event seed replays only complete LF-framed records, including cuts inside UTF-8 codepoints; a syntactically complete JSON record lacking LF remains an uncommitted tail.',
            'Unrepaired duplication, nonidentity reordering and interior deletion reject with JOURNAL_EVENT_IDENTITY. Removing only a suffix is indistinguishable from a shorter valid journal without an external pin.',
            'Payload changes without rehash reject with JOURNAL_CHAIN. A self-rehashed final event is accepted; changing an earlier event requires rebuilding all downstream links. Fully rebuilt reorder/duplicate/delete chains pass storage because storage does not interpret event meaning.',
            'Both semantic reducers reject every nonidentity five-event permutation, duplicate insertion and nonprefix deletion in the synthetic HALTED/no-request fixture. Valid prefixes remain unended until END.',
            'Truncation invalidates stale checkpoint/completion markers. Even regenerated matching markers cannot mark an unended prefix COMPLETE; an unframed tail after END also blocks completion.',
            'A rehashed false COMPLETED end rejects with END_BINDING. A semantically valid rehashed timestamp change invalidates old export pins, while regenerating all local markers yields a synthetic COMPLETE file export with HALTED terminal and zero provider requests. This is consistent with LOCAL_RECORD_ASSERTION_NOT_INDEPENDENT, not evidence of authentic execution.'
        ],
        'limits': [
            'This is an independent characterization lane without an I02 completion prerequisite. Passing this selected matrix is not the full applicable suite, integration acceptance, release acceptance, independent signoff or live readiness.',
            'No engine.run, MockRuntime construction, live authority validation, host identity lookup, transport exchange, credential read or model call is permitted by the replay tests. The fixtures are authored locally, not model observations.',
            'Synthetic COMPLETE controls describe file-export consistency only. Their terminal is HALTED; no experimental result, supervisor receipt or owner acceptance is created.',
            'Unkeyed hash links and mutable local markers cannot authenticate a wholesale semantically valid rewrite. These tests do not supply an external signed journal-head anchor or infer one exists.',
            'The bounded corpus is not exhaustive over arbitrary semantic payloads, filesystem races, machine crashes, media loss or all workflow states. No production source repair is indicated by a passing matrix.'
        ],
        'new_provider_requests': 0, 'integration_acceptance': False, 'release_acceptance': False,
        'independent_review': False, 'live_ready': False,
        'successful': summary['successful'] and unchanged and bool(partitions)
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
    raise SystemExit(run(args.output, args.worker))
