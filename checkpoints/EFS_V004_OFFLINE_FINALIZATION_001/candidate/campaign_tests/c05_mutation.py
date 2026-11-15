"""Bounded source mutation of pure rejection checks; never edit runtime files.

Run: python -B -m campaign_tests.c05_mutation --output work_evidence/C05/<new>
Each trial executes a single source edit in a fresh Python process. The C01-C03
oracles and frozen sources stay unchanged. A timeout/error is never a kill.
"""
import argparse
from datetime import datetime, timezone
import difflib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
TARGET = 'vendor/bridge_v002/efs_bridge/wire.py'
MODULES = {
    'echo': 'campaign_tests.test_c01_tools_echo_corpus',
    'settings': 'campaign_tests.test_c02_settings_boundaries',
    'parser': 'campaign_tests.test_c03_parser_edges',
}


def mutant(identity, group, objective, old, new, partition):
    return dict(id=identity, group=group, objective=objective, old=old, new=new,
                partition=partition, target_path=TARGET, category='wire')


# One exact unique source replacement per mutant. Selection and bounds are fixed,
# not chosen after observing failures. These are synthetic faults, not repairs.
MUTANTS = [
    mutant('echo_exact_only', 'echo', 'Reject the permitted null extension',
           'if canonical(returned) == canonical(requested):\n        return True',
           'return canonical(returned) == canonical(requested)', 'permitted null positive controls'),
    mutant('echo_any_tool_type', 'echo', 'Permit null extension on nonfunction tools',
           "actual.get('type') == expected.get('type') == 'function' and",
           'True and', 'nonfunction added null'),
    mutant('echo_nonnull_schema', 'echo', 'Ignore nonnull output_schema additions',
           "'output_schema' in actual and actual['output_schema'] is None",
           "'output_schema' in actual", 'nonnull output_schema'),
    mutant('echo_requested_schema', 'echo', 'Strip a requested explicit schema',
           "'output_schema' not in expected and", 'True and', 'requested explicit null/nonnull'),
    mutant('echo_all_top_nulls', 'echo', 'Strip arbitrary null fields on returned tools',
           'comparison = dict(actual)',
           'comparison = {k: v for k, v in actual.items() if v is not None or k == "output_schema"}',
           'unknown top-level null'),
    mutant('echo_python_equality', 'echo', 'Conflate bool/int and numeric encodings',
           'return canonical(compared) == canonical(requested)',
           'return compared == requested', 'bool/int, integer/float, signed zero'),
    mutant('echo_ignore_order', 'echo', 'Ignore returned tool array order',
           'return canonical(compared) == canonical(requested)',
           'return sorted(map(canonical, compared)) == sorted(map(canonical, requested))',
           'reordered tool list'),
    mutant('model_pin_disabled', 'settings', 'Skip the exact returned model pin',
           "if value.get('model') != MODEL:", "if False and value.get('model') != MODEL:",
           'missing/alias/wrong-type model'),
    mutant('tier_pin_disabled', 'settings', 'Skip default service tier verification',
           "if value.get('service_tier') != 'default':",
           "if False and value.get('service_tier') != 'default':", 'service tier mutations'),
    mutant('instructions_pin_disabled', 'settings', 'Skip instructions request binding',
           'for key, expected in pinned.items():',
           "for key, expected in pinned.items():\n        if key == 'instructions':\n            continue",
           'present differing instructions'),
    mutant('settings_python_equality', 'settings', 'Conflate false and zero in settings',
           'else canonical(value[key]) == canonical(expected))',
           'else value[key] == expected)', 'boolean/integer setting types'),
    mutant('request_hash_pin_disabled', 'settings', 'Skip prepared request hash binding while retaining size guard',
           "hashlib.sha256(raw).hexdigest() == prepared['body_sha256']",
           'True', 'corrupted prepared request SHA256 with intact byte count'),
    mutant('reasoning_pin_disabled', 'settings', 'Skip reasoning container and effort check',
           'if outer in value and (type(value[outer]) is not dict or key not in value[outer] or',
           "if outer != 'reasoning' and outer in value and (type(value[outer]) is not dict or key not in value[outer] or",
           'reasoning effort/container'),
    mutant('text_pin_disabled', 'settings', 'Skip text format check',
           'if outer in value and (type(value[outer]) is not dict or key not in value[outer] or',
           "if outer != 'text' and outer in value and (type(value[outer]) is not dict or key not in value[outer] or",
           'text format/container'),
    mutant('duplicate_json_allowed', 'parser', 'Allow duplicate JSON keys',
           "require(key not in value, 'DUPLICATE_JSON_KEY')",
           "require(True, 'DUPLICATE_JSON_KEY')", 'root/nested/escaped duplicate keys'),
    mutant('json_canonical_check_disabled', 'parser', 'Skip finite/Unicode validation after JSON load',
           'canonical(value)  # Also rejects exponent overflow and unpaired Unicode surrogates.',
           'pass  # Synthetic omitted post-load validation.', 'overflow and unpaired surrogate JSON'),
    mutant('call_extra_fields_allowed', 'parser', 'Permit extra call envelope keys',
           "set(item) != {'type', 'id', 'call_id', 'name', 'arguments', 'status'} or",
           "not {'type', 'id', 'call_id', 'name', 'arguments', 'status'} <= set(item) or",
           'extra call output_schema/null field'),
    mutant('arguments_byte_limit_inclusive', 'parser', 'Reject valid maximum argument bytes',
           "len(item['arguments'].encode('utf-8')) > 33792",
           "len(item['arguments'].encode('utf-8')) >= 33792", 'argument byte limit positive control'),
    mutant('arguments_character_limit', 'parser', 'Count characters instead of UTF-8 argument bytes',
           "len(item['arguments'].encode('utf-8')) > 33792",
           "len(item['arguments']) > 33792", 'multibyte argument byte limit'),
    mutant('duplicate_output_ids_allowed', 'parser', 'Permit duplicate output item IDs',
           "if item['id'] in ids:", "if False and item['id'] in ids:", 'duplicate output item ids'),
    mutant('mixed_outputs_allowed', 'parser', 'Allow messages alongside tool calls',
           'if calls and messages:', 'if False and calls and messages:', 'mixed call and final output'),
    mutant('output_count_65_allowed', 'parser', 'Allow a 65th output item',
           'not 1 <= len(output) <= 64', 'not 1 <= len(output) <= 65', '64/65 output count boundary'),
    mutant('final_character_limit', 'parser', 'Count characters instead of UTF-8 final bytes',
           "len(item['content'][0]['text'].encode('utf-8')) > 65536",
           "len(item['content'][0]['text']) > 65536", 'multibyte final byte limit'),
    mutant('call_name_81_allowed', 'parser', 'Allow an oversized function name',
           "not _string(item['name'], 80)", "not _string(item['name'], 81)", '80/81 function name boundary'),
]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def mutated_source(source, spec):
    if source.count(spec['old']) != 1:
        raise ValueError('MUTATION_ANCHOR_NOT_UNIQUE:' + spec['id'])
    changed = source.replace(spec['old'], spec['new'], 1)
    compile(changed, TARGET, 'exec')
    if changed == source:
        raise ValueError('NO_OP_MUTATION:' + spec['id'])
    return changed


def trial(identity, output):
    """Child only: execute changed source in the already imported pure module."""
    from launcher import binding
    from efs_bridge import wire
    from campaign_tests.run_offline_validation import RecordingResult, flatten, summarize_result
    before = binding.check_source()
    original = (ROOT / TARGET).read_text()
    spec = next((s for s in MUTANTS if s['id'] == identity), None)
    if spec is None and identity not in ('control', 'post_control'):
        raise ValueError('UNKNOWN_MUTANT')
    changed = original if spec is None else mutated_source(original, spec)
    if spec:
        # Module identity remains stable; imported callables see this namespace.
        # No runtime source file, frozen baseline or oracle is written.
        exec(compile(changed, TARGET, 'exec'), wire.__dict__)
    modules = list(MODULES.values()) if spec is None else [MODULES[spec['group']]]
    suite = unittest.TestLoader().loadTestsFromNames(modules)
    ids = [t.id() for t in flatten(suite)]
    stream = io.StringIO()
    started = time.monotonic()
    result = unittest.TextTestRunner(stream=stream, verbosity=2,
                                     resultclass=RecordingResult).run(suite)
    summary, rows = summarize_result(result, ids)
    after = binding.check_source()
    report = dict(identity=identity, source=before, source_unchanged=before == after,
                  original_sha256=sha(original.encode()), mutant_sha256=sha(changed.encode()),
                  runtime_seconds=time.monotonic() - started, test_summary=summary,
                  methods=rows, fixture_outcomes=result.fixture_outcomes,
                  failing_subtests=[r for r in result.subtests if r['outcome'] != 'PASS'])
    output.mkdir(parents=True, exist_ok=False)
    (output / 'tests.log').write_text(stream.getvalue())
    if spec:
        (output / 'mutation.patch').write_text(''.join(difflib.unified_diff(
            original.splitlines(True), changed.splitlines(True),
            fromfile='a/' + TARGET, tofile='synthetic-mutant/' + TARGET)))
    write_json(output / 'RESULTS.json', report)
    return 0  # Assertion failures are expected data; parent classifies them.


def classify_trial(report, control_ok):
    """Only assertion failures on a clean control can kill a source mutant."""
    summary = report['test_summary']
    if (not control_ok or not report['source_unchanged'] or summary['errors']
            or summary['not_run'] or summary['skips'] or summary['expected_failures']
            or summary['unexpected_successes'] or report['fixture_outcomes']):
        return 'INVALID_TRIAL'
    if summary['failures']:
        return 'KILLED'
    return 'SURVIVED' if summary['successful'] else 'INVALID_TRIAL'


def execute(identity, output):
    command = [sys.executable, '-I', '-B', str(Path(__file__).resolve()),
               '--child', identity, '--output', str(output)]
    try:
        process = subprocess.run(command, cwd=ROOT, capture_output=True,
                                 text=True, timeout=40, check=False)
    except subprocess.TimeoutExpired as exc:
        output.mkdir(parents=True, exist_ok=True)
        (output / 'process-error.log').write_text('TIMEOUT\n' + str(exc))
        return None
    output.mkdir(parents=True, exist_ok=True)
    (output / 'stdout.log').write_text(process.stdout)
    (output / 'stderr.log').write_text(process.stderr)
    if process.returncode or not (output / 'RESULTS.json').is_file():
        write_json(output / 'process-error.json', {'returncode': process.returncode})
        return None
    return json.loads((output / 'RESULTS.json').read_bytes())


def evidence_output(output):
    output = output.resolve()
    if not output.is_relative_to((ROOT / 'work_evidence/C05').resolve()):
        raise ValueError('C05_EVIDENCE_OUTPUT_MUST_BE_UNDER_WORK_EVIDENCE_C05')
    return output


def run(output):
    from launcher import binding
    output = evidence_output(output)
    output.mkdir(parents=True, exist_ok=False)
    before = binding.check_source()
    # Bind test/corpus bytes as well as the production source to this trial.
    started = datetime.now(timezone.utc).isoformat()
    rows, tasks = [], []
    write_json(output / 'MANIFEST.json', MUTANTS)
    control = execute('control', output / 'control')
    control_ok = control is not None and classify_trial(control, True) == 'SURVIVED'
    if control_ok:
        for spec in MUTANTS:
            if (ROOT.parent / 'scratch/checkpoint-request-0017.json').is_file():
                break
            report = execute(spec['id'], output / spec['id'])
            outcome = 'PROCESS_ERROR' if report is None else classify_trial(report, control_ok)
            evidence_file = 'RESULTS.json' if report is not None else 'stderr.log'
            if not (output / spec['id'] / evidence_file).exists():
                evidence_file = 'process-error.log'
            row = {**{k: spec[k] for k in ('id', 'objective', 'group', 'partition', 'target_path')},
                   'outcome': outcome, 'evidence_path': 'candidate/' + str(
                       (output / spec['id'] / evidence_file).relative_to(ROOT))}
            if report:
                row['assertion_witnesses'] = [r['id'] for r in report['methods'] if r['outcome'] == 'FAIL']
                row['failing_subtests'] = report['failing_subtests']
            rows.append(row)
            if outcome == 'SURVIVED':
                tasks.append(dict(category=spec['category'], target_path=TARGET,
                    objective='Add a targeted regression for surviving synthetic mutant ' + spec['id']
                              + ': ' + spec['objective'] + '. Do not weaken the current oracle.',
                    partition=spec['partition'], evidence_path=row['evidence_path'],
                    evidence_objective='Show the existing focused suite passes the source mutant, then '
                                       'a reduced new assertion fails on the mutant and passes original source. '
                                       'Survival alone is not a reproduced production defect.'))
            write_json(output / 'PROGRESS.json', {'completed': len(rows), 'planned': len(MUTANTS),
                                                  'mutants': rows, 'survivor_tasks': tasks})
    checkpoint_requested = (ROOT.parent / 'scratch/checkpoint-request-0017.json').is_file()
    post = execute('post_control', output / 'post_control') if control_ok and not checkpoint_requested else None
    post_ok = post is not None and classify_trial(post, True) == 'SURVIVED'
    after = binding.check_source()
    counts = {key: sum(r['outcome'] == key for r in rows) for key in
              ('KILLED', 'SURVIVED', 'INVALID_TRIAL', 'PROCESS_ERROR')}
    report = dict(schema='efs-c05-bounded-source-mutation/1', task_id='C05', worker=17,
        provenance='WORKER_GENERATED_NOT_SUPERVISOR_OR_OWNER_RECEIPT',
        started_utc=started, finished_utc=datetime.now(timezone.utc).isoformat(),
        source=before, source_unchanged=before == after, planned_mutants=len(MUTANTS),
        executed_mutants=len(rows), counts=counts, mutants=rows, survivor_tasks=tasks,
        control_ok=control_ok, post_control_ok=post_ok,
        target_path=TARGET, original_target_sha256=sha((ROOT / TARGET).read_bytes()),
        successful=control_ok and post_ok and len(rows) == len(MUTANTS)
                   and not counts['INVALID_TRIAL'] and not counts['PROCESS_ERROR'] and before == after,
        limits=['Fixed finite fault set; mutation score is not exhaustive correctness or coverage.',
                'Mutants run only in isolated process memory; runtime and oracle files are unchanged.',
                'Survivors produce targeted coverage tasks, not claims of a production defect.',
                'No live transitions, provider observations, release acceptance or independent review.'],
        new_provider_requests=0, integration_acceptance=False, release_acceptance=False)
    write_json(output / 'RESULTS.json', report)
    write_json(output / 'SURVIVOR_TASKS.json', tasks)
    print(json.dumps({k: report[k] for k in ('counts', 'successful', 'control_ok', 'post_control_ok')}))
    return 0 if report['successful'] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--child', choices=['control', 'post_control'] + [m['id'] for m in MUTANTS])
    args = parser.parse_args()
    return trial(args.child, args.output) if args.child else run(args.output)


if __name__ == '__main__':
    raise SystemExit(main())
