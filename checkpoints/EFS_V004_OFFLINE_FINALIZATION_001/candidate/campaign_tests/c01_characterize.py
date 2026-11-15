"""Reproduce the bounded C01 trial and emit worker-owned evidence, offline only.

Run from the candidate root with python -B -m campaign_tests.c01_characterize
--output work_evidence/C01/<fresh-directory>. No launcher transitions occur.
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
from campaign_tests.c01_tools_echo_corpus import CORPUS_PATH, SEED
from campaign_tests.run_offline_validation import RecordingResult, flatten, summarize_result
from campaign_tests.test_c01_tools_echo_corpus import CORPUS, observe_case, wrong_rule_witnesses


def run(output):
    out = Path(output).resolve()
    evidence_root = (ROOT / 'work_evidence/C01').resolve()
    if not out.is_relative_to(evidence_root):
        raise ValueError('C01_EVIDENCE_OUTPUT_MUST_BE_UNDER_WORK_EVIDENCE_C01')
    out.mkdir(parents=True, exist_ok=False)
    before = binding.check_source()
    suite = unittest.defaultTestLoader.loadTestsFromName('campaign_tests.test_c01_tools_echo_corpus')
    ids = [test.id() for test in flatten(suite)]
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2,
                                     resultclass=RecordingResult).run(suite)
    summary, methods = summarize_result(result, ids)
    (out / 'tests.log').write_text(stream.getvalue())
    rows = [observe_case(case) for case in CORPUS['cases']]
    mutants = wrong_rule_witnesses()
    mismatches = [row for row in rows if
                  row['expected_accepted'] is not row['oracle_accepted'] or
                  row['expected_accepted'] is not row['helper_accepted'] or
                  row['mapper_kind'] != ('TOOLS' if row['expected_accepted']
                                         else 'RETURNED_SETTINGS_MISMATCH') or
                  not all(row[key] for key in ('inputs_unchanged',
                                               'retained_body_unchanged',
                                               'parsed_body_unchanged'))]
    after = binding.check_source()
    source_paths = ['vendor/bridge_v002/efs_bridge/wire.py',
                    'campaign_tests/c01_tools_echo_corpus.py',
                    'campaign_tests/test_c01_tools_echo_corpus.py',
                    'campaign_tests/c01_characterize.py',
                    'campaign_tests/fixtures/tools_echo/request.json',
                    'campaign_tests/fixtures/tools_echo/response.json',
                    str(CORPUS_PATH.relative_to(ROOT))]
    report = {
        'schema': 'efs-c01-independent-characterization/1', 'task_id': 'C01',
        'worker': 12, 'provenance': 'WORKER_GENERATED_NOT_SUPERVISOR_OR_OWNER_RECEIPT',
        'recorded_utc': datetime.now(timezone.utc).isoformat(), 'seed': SEED,
        'hypothesis': 'Recovered helper and prepared pure mapper implement exactly the one-way top-level function output_schema:null allowance over this bounded corpus.',
        'oracle': 'Requested key sets/values remain exact; the sole possible added key is output_schema:null on a requested function.',
        'cases': len(rows),
        'expected_acceptance': dict(Counter('ACCEPT' if c['accepted'] else 'REJECT'
                                            for c in CORPUS['cases'])),
        'partitions': dict(Counter(c['partition'] for c in CORPUS['cases'])),
        'source': before, 'source_unchanged': before == after,
        'input_sha256': {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest()
                         for p in source_paths},
        'test_summary': summary, 'outcomes': methods, 'subtests': result.subtests,
        'fixture_outcomes': result.fixture_outcomes,
        'case_observations': rows, 'mismatches': mismatches,
        'wrong_rule_witnesses': mutants,
        'limits': [
            'Bounded synthetic characterization, not exhaustive equivalence proof.',
            'All generated response variations are synthetic; no new provider observation.',
            'Malformed but exactly equal JSON passes the inherited equality fast path; equality is not tool-schema validation.',
            'A missing tools echo remains optional in the recovered mapper.',
            'Tools echoes are unbound when prepared=None; this trial supplies prepared request bytes.',
            'No runtime execution of custom/nonfunction tool definitions is claimed.',
            'No integration acceptance, release acceptance, independent review or live readiness.'],
        'new_provider_requests': 0, 'integration_acceptance': False,
        'release_acceptance': False, 'independent_review': False,
        'successful': summary['successful'] and not mismatches and
                      all(row['killed'] for row in mutants) and before == after,
    }
    (out / 'RESULTS.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({key: report[key] for key in
                      ('cases', 'expected_acceptance', 'test_summary', 'successful')}, indent=2))
    return 0 if report['successful'] else 1


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    raise SystemExit(run(parser.parse_args().output))
