"""Deterministic preparation; never imports or invokes a provider transport."""
import json
import subprocess
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from evidence_first_soc.ingest import ingest_file
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.storage import Store
from evidence_first_soc.temporal_graph.builder import build
from evidence_first_soc.temporal_graph.cases import build_cases
from evidence_first_soc.temporal_graph.hypotheses import derive
from evidence_first_soc.model_eval.packet import packet, baseline, canonical, digest, exposure
from evidence_first_soc.model_eval.broker import raw_view
from evidence_first_soc.model_eval.contracts import TaskSpec, VERSION
from evidence_first_soc.model_eval.freeze import verify_freeze

START = '00412b30149f1bfcde0826f19710032fc24eea41'
ROOT = Path('/home/whitehat/Desktop/evidence-first-soc')
OUT = Path('experiments/phase4b/authorization_preflight_v1')
MODEL = 'ministral-8b-2512'
PROVIDER = 'Mistral AI'
CONDITIONS = ('STRUCTURED_CASE', 'RAW_ORIENTED_CASE')
CONFIG = dict(model=MODEL, temperature=0, top_p=1, random_seed=0,
              max_tokens=2000, n=1, stream=False, tools=[], tool_choice='none',
              parallel_tool_calls=False, presence_penalty=0, frequency_penalty=0,
              safe_prompt=False, stop=None, service_tier='standard_only')


def file_hash(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def git(*args):
    return subprocess.check_output(['git', *args], text=True).strip()


def verify_phase4a():
    verify_freeze('experiments/phase4/freeze.json')
    if git('rev-parse', 'evidence-first-soc-phase4a-v1^{commit}') != START:
        raise ValueError('Phase-4A tag changed')
    historical = json.loads(Path('experiments/phase4/historical.json').read_bytes())
    historical['evidence-first-soc-phase4a-v1'] = dict(object='012e709ac64118574400cc714c4cb8ca331ab25f', commit=START)
    for tag, expected in historical.items():
        if git('rev-parse', tag) != expected['object'] or git('rev-parse', tag+'^{commit}') != expected['commit']:
            raise ValueError('historical tag changed')
    # Every pre-existing tracked byte is immutable in this preflight.
    for name in git('ls-tree', '-r', '--name-only', START).splitlines():
        if Path(name).read_bytes() != subprocess.check_output(['git', 'show', START+':'+name]):
            raise ValueError('baseline file changed: '+name)
    return historical


def selected_cases():
    plan = json.loads(Path('experiments/phase4/pilot_plan.json').read_bytes())
    rows = json.loads(Path('experiments/phase4/capability_cases.json').read_bytes())
    evaluation = [r for r in rows if r['split'] == 'evaluation']
    if len(evaluation) != 6 or len(set(plan['cases'])) != 6 or set(plan['cases']) != {r['case_key'] for r in evaluation}:
        raise ValueError('PHASE_4B_MANIFEST_NOT_FREEZABLE')
    for row in rows:
        if row['queried'] or file_hash(row['path']) != row['sha256']:
            raise ValueError('queried or changed case')
        if row['selection'] != 'largest deterministic case; ties by case_id':
            raise ValueError('PHASE_4B_MANIFEST_NOT_FREEZABLE')
    return [next(r for r in evaluation if r['case_key'] == key) for key in plan['cases']]


def serialize_request(view):
    schema = json.loads(Path('schemas/phase4_proposal.json').read_bytes())
    packet_hash = digest(view) if hasattr(view, 'model_dump') else view['source_packet_sha256']
    return canonical({**CONFIG, 'messages': [
        {'role': 'system', 'content': TaskSpec().instruction},
        {'role': 'user', 'content': canonical(dict(case_packet=view.model_dump(mode='json')
            if hasattr(view, 'model_dump') else view, source_packet_sha256=packet_hash)).decode()}],
        'response_format': {'type': 'json_schema', 'json_schema': {
            'name': 'phase4_proposal', 'strict': True, 'schema': schema}}})


def prepare_artifacts():
    if Path.cwd() != ROOT:
        raise ValueError('source paths are frozen to the authorized repository root')
    if git('branch', '--show-current') != 'phase4b/local-model-pilot':
        raise ValueError('required Phase-4B branch is not checked out')
    historical = verify_phase4a()
    artifacts, cases, attempts = {}, [], []
    for row in selected_cases():
        with TemporaryDirectory(prefix='phase4b-offline-') as tmp:
            store = Store(tmp)
            # Synthetic replay metadata anchor; sensor timestamps and source bytes are untouched.
            with patch('evidence_first_soc.ingest.now', return_value=datetime(2026, 9, 7, tzinfo=timezone.utc)):
                refs = ingest_file(row['path'], 'sysmon', 'lab', store)
            graph = build([normalize(r, store.read_raw(r.raw_record_id)) for r in refs], store=store)
            case = sorted(build_cases(graph), key=lambda c: (-len(c.member_event_ids), c.case_id))[0]
            p = packet(graph, case, derive(graph, case), store)
            raw = raw_view(p, store, [x['field'] for x in p.disclosure_catalog])
            prefix = 'cases/'+row['case_key']+'/'
            values = {'packet.json': p, 'baseline.json': baseline(p), 'raw_oriented.json': raw,
                      'exposure.json': exposure(p)}
            # Exact per-case fact replacement, in addition to full snapshots of both arms.
            values['representation_difference.json'] = dict(
                retained='All packet sections and observed-event metadata except observed_events[*].facts',
                removed=[{'event_id': e['event_id'], 'facts': e['facts']} for e in p.observed_events],
                added=raw['raw_disclosures'], wrapper_keys=['representation', 'case_context', 'raw_disclosures', 'source_packet_sha256'],
                source_evidence_identical=True, source_packet_sha256=digest(p))
            for name, value in values.items():
                artifacts[prefix+name] = canonical(value)
            cases.append({**row, 'case_id': p.case_id, 'snapshot_id': p.snapshot_id,
                          'packet_path': prefix+'packet.json', 'packet_sha256': digest(p),
                          'baseline_path': prefix+'baseline.json', 'baseline_sha256': digest(baseline(p)),
                          'raw_sha256': digest(raw)})
            for condition, view in zip(CONDITIONS, (p, raw)):
                body = serialize_request(view)
                name = prefix+condition+'.request.json'
                artifacts[name] = body
                attempts.append(dict(attempt_id=f'attempt-{len(attempts)+1:04d}', case_id=p.case_id,
                                     case_key=row['case_key'], condition=condition, request_path=name,
                                     request_sha256=sha256(body).hexdigest(), packet_sha256=digest(p)))
    return artifacts, cases, attempts, historical


def manifest(artifacts, cases, attempts, historical):
    design = Path('docs/phase4_experiment_design.md').read_text()
    tokenization = json.loads(Path('experiments/phase4b/tokenization_v1.json').read_bytes())
    if [{k:v for k,v in row.items() if k not in ('message_tokens_lower_bound', 'exceeds_input_ceiling')}
            for row in tokenization['attempts']] != attempts:
        raise ValueError('tokenization request binding mismatch')
    return dict(experiment_id='phase4b-local-model-pilot-authorization-preflight-v1',
        version='phase4b/1.0', starting_head=START, branch='phase4b/local-model-pilot',
        phase4a_freeze_sha256=file_hash('experiments/phase4/freeze.json'), historical_tags=historical,
        cases=cases, conditions=list(CONDITIONS), deterministic_condition='DETERMINISTIC_BASELINE',
        attempts=attempts, responses_per_case_condition=1, attempt_ceiling=12, dollar_ceiling_usd='1.00',
        max_input_tokens=12000, max_output_tokens=2000, worst_case_spend_usd='0.0252',
        budget_formula='12 * (12000 * 0.15 + 2000 * 0.15) / 1000000',
        provider=PROVIDER, model=MODEL, model_family='Ministral 3 8B', deployment_class='LOCAL_CLASS',
        model_configuration=CONFIG, response_format=json.loads(next(v for k,v in artifacts.items() if k.endswith('.request.json')))['response_format'],
        pricing=json.loads(Path('experiments/phase4b/provider_metadata_v1.json').read_bytes()),
        tokenization=tokenization, readiness='BLOCKED_INPUT_CEILING',
        task_specification=TaskSpec().model_dump(mode='json'), task_specification_sha256=digest(TaskSpec()),
        proposal_schema_sha256=file_hash('schemas/phase4_proposal.json'), schema_version=VERSION,
        validator=dict(version=VERSION, path='src/evidence_first_soc/model_eval/validation.py',
                       sha256=file_hash('src/evidence_first_soc/model_eval/validation.py')),
        frozen_design=design, stop_rules=next(line for line in design.splitlines() if line.startswith('Predeclared STOP_LOCAL_MODEL_LINE:')),
        endpoints_source='docs/phase4_experiment_design.md', aggregate_score=None,
        artifact_hashes={k:sha256(v).hexdigest() for k,v in sorted(artifacts.items())},
        implementation_hashes={str(p):file_hash(p) for p in sorted(Path('src/evidence_first_soc/local_pilot').glob('*.py'))},
        output_custody='experiments/phase4b/live/'+ 'phase4b-local-model-pilot-authorization-preflight-v1/<attempt_id>/',
        custody_files=['request.bin', 'reservation.json', 'response.bin', 'record.json'],
        credential_environment_variable='MISTRAL_API_KEY', authorization='NO',
        application_retries=0, transport_retries=0, provider_internal_retries='not exposed or verifiable',
        nondeterminism='Temperature 0 and seed 0 do not certify bitwise determinism of hosted serving.',
        disclosure='Hosted inference is a proxy for an open-weight model class designed for plausible local/edge deployment. This evaluates semantic capability under the specified evidence representation. It does not measure actual local GPU requirements, throughput, latency, energy use, offline operation, on-premise data privacy, or local deployment cost.',
        source_replay=dict(sensor='lab', ingest_timestamp='2026-09-07T00:00:00Z',
                           note='Fixed synthetic replay metadata; original telemetry bytes and sensor times unchanged.'),
        experimental_provider_calls=0)


def freeze():
    artifacts, cases, attempts, historical = prepare_artifacts()
    result = manifest(artifacts, cases, attempts, historical)
    data = canonical(result)
    for name, value in artifacts.items():
        path = OUT/name
        path.parent.mkdir(parents=True, exist_ok=True)
        Store.immutable_write(path, value)
    Store.immutable_write(OUT/'manifest.json', data)
    hash_value = sha256(data).hexdigest()
    Store.immutable_write(OUT/'manifest.sha256', (hash_value+'\n').encode())
    authorization = f'''PHASE_4B_LIVE_AUTHORIZATION
MODEL = {MODEL}
PROVIDER = {PROVIDER}
ATTEMPT_CEILING = 12
DOLLAR_CEILING_USD = 1.00
MANIFEST_SHA256 = {hash_value}
AUTHORIZED = NO
'''
    Store.immutable_write(OUT/'live_authorization.txt', authorization.encode())
    return hash_value


if __name__ == '__main__':
    print(freeze())
