"""Reproduce C03's independent offline characterization into a fresh directory.

python3 -B -m campaign_tests.c03_characterize --output work_evidence/C03/<fresh>
Worker evidence only; no supervisor receipt, integration or release acceptance.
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
from campaign_tests.test_c03_parser_edges import CORPUS, observe_case, violations


def run(output):
    out = Path(output).resolve()
    if not out.is_relative_to((ROOT / 'work_evidence/C03').resolve()):
        raise ValueError('C03_EVIDENCE_OUTPUT_MUST_BE_UNDER_WORK_EVIDENCE_C03')
    out.mkdir(parents=True, exist_ok=False)
    before = binding.check_source()
    suite = unittest.defaultTestLoader.loadTestsFromName('campaign_tests.test_c03_parser_edges')
    ids = [t.id() for t in flatten(suite)]
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2, resultclass=RecordingResult).run(suite)
    summary, methods = summarize_result(result, ids)
    (out / 'tests.log').write_text(stream.getvalue())
    rows = []
    for case in CORPUS['cases']:
        for mode in ('exact', 'permitted_null'):
            try:
                row = observe_case(case, mode)
                row['violations'] = violations(row)
            except Exception as exc:
                row = {'id': case['id'], 'tool_echo': mode, 'exception_type': type(exc).__name__,
                       'violations': ['UNHANDLED_EXCEPTION']}
            rows.append(row)
    after = binding.check_source()
    paths = ['vendor/bridge_v002/efs_bridge/wire.py',
             'vendor/bridge_v002/efs_bridge/storage.py',
             'vendor/bridge_v002/baseline_009/frozen/efs_integration/parser.py',
             'vendor/bridge_v002/baseline_009/frozen/efs_integration/runtime.py',
             'vendor/bridge_v002/baseline_009/frozen/efs_integration/common.py',
             'vendor/bridge_v002/baseline_009/frozen/efs_integration/contract.py',
             'vendor/bridge_v002/baseline_009/frozen/parent_v2/efs_answer_v2/common.py',
             'campaign_tests/c03_parser_corpus.py', 'campaign_tests/test_c03_parser_edges.py',
             'campaign_tests/c03_characterize.py', 'campaign_tests/fixtures/c03_parser/corpus.json',
             'campaign_tests/fixtures/tools_echo/request.json',
             'campaign_tests/fixtures/tools_echo/response.json']
    mismatches = [row for row in rows if row['violations']]
    report = {'schema': 'efs-c03-independent-characterization/1', 'task_id': 'C03', 'worker': 14,
              'provenance': 'WORKER_GENERATED_NOT_SUPERVISOR_OR_OWNER_RECEIPT',
              'recorded_utc': datetime.now(timezone.utc).isoformat(),
              'hypothesis': 'The recovered strict outer JSON/envelope boundary rejects malformed bodies and call fields; opaque argument/final strings remain unchanged for separate frozen structural admission.',
              'oracle': 'Finite recipe labels from the recovered documented subset and local schema; no mapper-generated expected outputs. Exact/permitted-null echo controls share every parser partition.',
              'cases': len(CORPUS['cases']), 'observations': len(rows),
              'partitions': dict(Counter(c['partition'] for c in CORPUS['cases'])),
              'source': before, 'source_unchanged': before == after,
              'input_sha256': {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in paths},
              'python_version': sys.version,
              'integer_string_digit_limit': sys.get_int_max_str_digits(),
              'test_summary': summary, 'outcomes': methods, 'subtests': result.subtests,
              'fixture_outcomes': result.fixture_outcomes,
              'case_observations': rows, 'mismatches': mismatches,
              'limits': [
                  'Bounded deterministic synthetic corpus, not exhaustive fuzzing or provider observations.',
                  'Outer call_id allows 256 characters; mock admission requires ASCII identifier syntax and at most 80.',
                  'Duplicate call_id values reach the runtime; distinct output item ids are required by the mapper.',
                  'Malformed argument strings may classify TOOLS; this is not successful tool admission.',
                  'Final wire text limit is 65536 bytes; frozen finding parser limit is 32768 bytes.',
                  'The frozen inner JSON canonicalizer retains escaped surrogates; case_id enum still rejects the tested surrogate.',
                  'The 5000-digit integer rejection characterizes the recorded interpreter default; alternate interpreter limits are not proven.',
                  'Structural finding admission does not prove factual correctness or public answer-contract compliance.',
                  'No I02 acceptance, integration/release acceptance, independent signoff or live readiness is claimed.'],
              'new_provider_requests': 0, 'integration_acceptance': False,
              'release_acceptance': False, 'independent_review': False, 'live_ready': False,
              'successful': summary['successful'] and not mismatches and before == after}
    (out / 'RESULTS.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({k: report[k] for k in ('cases', 'observations', 'test_summary', 'successful')}, indent=2))
    return 0 if report['successful'] else 1


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    raise SystemExit(run(parser.parse_args().output))
