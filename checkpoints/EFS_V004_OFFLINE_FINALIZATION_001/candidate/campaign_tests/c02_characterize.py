"""Reproduce C02's pure offline characterization in a fresh evidence directory.

python3 -B -m campaign_tests.c02_characterize --output work_evidence/C02/<fresh>
This emits worker evidence, never an acceptance receipt or provider observation.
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
from campaign_tests.test_c02_settings_boundaries import CORPUS, observe_case


def run(output, *, worker=None):
    out = Path(output).resolve()
    if not out.is_relative_to((ROOT / 'work_evidence/C02').resolve()):
        raise ValueError('C02_EVIDENCE_OUTPUT_MUST_BE_UNDER_WORK_EVIDENCE_C02')
    out.mkdir(parents=True, exist_ok=False)
    before = binding.check_source()
    suite = unittest.defaultTestLoader.loadTestsFromName('campaign_tests.test_c02_settings_boundaries')
    ids = [t.id() for t in flatten(suite)]
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2,
                                     resultclass=RecordingResult).run(suite)
    summary, methods = summarize_result(result, ids)
    (out / 'tests.log').write_text(stream.getvalue())
    rows = [observe_case(case, mode) for case in CORPUS['cases']
            for mode in ('exact', 'permitted_null')]
    mismatches = [row for row in rows if
                  (row['kind'], row['reason']) != (row['expected_kind'], row['expected_reason'])
                  or not all(row[k] for k in ('inputs_unchanged', 'retained_body_unchanged',
                                               'parsed_body_unchanged'))]
    after = binding.check_source()
    inputs = ['vendor/bridge_v002/efs_bridge/wire.py',
              'campaign_tests/c02_settings_corpus.py',
              'campaign_tests/test_c02_settings_boundaries.py',
              'campaign_tests/c02_characterize.py',
              'campaign_tests/fixtures/c02_settings/corpus.json',
              'campaign_tests/fixtures/tools_echo/request.json',
              'campaign_tests/fixtures/tools_echo/response.json',
              'campaign_tests/fixtures/tools_echo/usage_expected.json']
    report = {
        'schema': 'efs-c02-independent-characterization/1', 'task_id': 'C02', 'worker': worker,
        'provenance': 'WORKER_GENERATED_NOT_SUPERVISOR_OR_OWNER_RECEIPT',
        'recorded_utc': datetime.now(timezone.utc).isoformat(),
        'hypothesis': 'Existing model/tier/instruction/settings boundaries reject each isolated forbidden mutation equally with exact and permitted-null tools echoes.',
        'oracle': 'Explicit operation labels: required model/tier pins; optional echoes exact when present; present reasoning/text containers require exact effort/format.',
        'cases': len(CORPUS['cases']), 'mapper_observations': len(rows),
        'partitions': dict(Counter(c['partition'] for c in CORPUS['cases'])),
        'expected_case_kinds': dict(Counter(c['expected_kind'] for c in CORPUS['cases'])),
        'source': before, 'source_unchanged': before == after,
        'input_sha256': {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in inputs},
        'test_summary': summary, 'outcomes': methods, 'subtests': result.subtests,
        'fixture_outcomes': result.fixture_outcomes,
        'case_observations': rows, 'mismatches': mismatches,
        'limits': [
            'Bounded synthetic mutations, not exhaustive proof or new provider observations.',
            'Missing optional settings/tools/instructions echoes remain accepted; explicit null is distinct.',
            'Without prepared bytes instructions/tools are unbound; model/tier remain checked.',
            'Include and unknown response metadata, including extra reasoning/text siblings, are unpinned.',
            'Request construction is tested without sending bytes; no runtime workflow or production transition occurs.',
            'No I02 prerequisite acceptance, integration/release acceptance, independent signoff or live readiness is claimed.'],
        'new_provider_requests': 0, 'integration_acceptance': False,
        'release_acceptance': False, 'independent_review': False, 'live_ready': False,
        'successful': summary['successful'] and not mismatches and before == after,
    }
    (out / 'RESULTS.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({k: report[k] for k in ('cases', 'mapper_observations', 'test_summary', 'successful')}, indent=2))
    return 0 if report['successful'] else 1


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--worker', type=int, help='Worker ordinal, omitted when unassigned.')
    args = parser.parse_args()
    raise SystemExit(run(args.output, worker=args.worker))
