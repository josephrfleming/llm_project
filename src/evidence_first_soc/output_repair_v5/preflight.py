"""Deterministic V5 generation and independent-commit custody verification.

Only provider envelope metadata is projected from historical responses. Output
content is never used in request generation, diagnosis, or configuration choices.
No transport is imported and no live execution entry point exists.
"""
import argparse
from copy import deepcopy
from decimal import Decimal
import json
from pathlib import Path
import re
import subprocess

from evidence_first_soc.custody_preflight_v4 import verify as v4
from evidence_first_soc.input_budget_v2.compaction import expand
from evidence_first_soc.local_pilot import preflight as v1
from evidence_first_soc.model_eval.contracts import TaskSpec
from evidence_first_soc.model_eval.packet import canonical, digest, Packet
from evidence_first_soc.model_eval.validation import REQUIREMENTS
from evidence_first_soc.tokenizer_preflight_v3.preflight import OfficialCounter, TOKENIZER_SHA256

START = 'fd071f988e8472c027ae3959ff9dbb36587cc7f4'
BRANCH = 'phase4b/local-model-pilot'
V4_COMMIT = '9c4fa8c47c22c6b4681ed295f65425e8ccc0aa96'
V4_HASH = '3a7cb57a970afa1c33727e96fa86bac59170226a93165b6b1ea8699ee04568bf'
OUT = Path('experiments/phase4b/output_budget_repair_preflight_v5')
PRIOR = Path('experiments/phase4b/live_pilot_v1_execution_v2')
FUTURE_RUN = 'live_pilot_v2_output_budget_repair'
FUTURE_PATH = Path('experiments/phase4b') / FUTURE_RUN
COUNTS = dict(clear_sequence=9372, weakening=6057, competing=5484,
              request_only=3466, clock_ambiguity=2814, missing_link=2356)
CAPACITY = dict(provider='Mistral AI', model='ministral-8b-2512',
    source='https://docs.mistral.ai/models/ministral-3-8b-25-12',
    checked_at_utc='2026-09-08T04:40:51Z', published_context='256k',
    conservative_context_capacity_tokens=256000,
    scope='Public documentation only; no authenticated API/model-capability probe')
DECLARATIONS = dict(OUTPUT_DELIVERY_BUDGET_CHANGED='YES', SCIENTIFIC_DESIGN_CHANGED='NO',
    PROMPT_CHANGED='NO', TASK_CHANGED='NO', EVALUATION_CASES_CHANGED='NO',
    INPUT_REPRESENTATION_CHANGED='NO', VALIDATOR_CHANGED='NO',
    EVALUATION_CASES_PREVIOUSLY_QUERIED='YES', MODEL_OUTPUTS_ALREADY_EXIST='YES',
    SUBJECTIVE_OUTPUT_REVIEW_BEFORE_V5='NO', PROMPT_TUNING_FROM_RESPONSE_CONTENT='NO',
    ATTACK_TUNING_FROM_RESPONSE_CONTENT='NO', OUTPUT_BUDGET_CHANGED_FROM_DELIVERY_METADATA='YES',
    LOCAL_CLASS_INCREMENTAL_VALUE='UNADJUDICATED', LOCAL_CLASS_GENERAL_UTILITY='NOT_ESTABLISHED',
    FRONTIER_ESCALATION_BENEFIT='NOT_TESTED', ACTUAL_LOCAL_DEPLOYMENT='NOT_TESTED',
    PROMPT_INJECTION_RESISTANCE='NOT_ESTABLISHED', EXPERIMENTAL_PROVIDER_CALLS=0,
    PHASE_4B_LIVE_AUTHORIZATION='NOT_YET_GRANTED', AUTHORIZED='NO')


def read(path):
    return json.loads(Path(path).read_bytes())


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def metadata_projection(response_bytes):
    """Allowlist projection: never return or inspect choices[].message/content."""
    body = json.loads(response_bytes)
    require(isinstance(body.get('usage'), dict), 'provider usage unavailable')
    require(len(body.get('choices', [])) == 1, 'expected one provider choice')
    return dict(model=body.get('model'), finish_reason=body['choices'][0].get('finish_reason'),
                prompt_tokens=body['usage'].get('prompt_tokens'),
                completion_tokens=body['usage'].get('completion_tokens'),
                total_tokens=body['usage'].get('total_tokens'))


def ceiling_hit(metadata, configured_max_output_tokens, delivery_state):
    return (delivery_state == 'TRUNCATED' and metadata['finish_reason'] == 'length'
            and type(metadata['completion_tokens']) is int
            and metadata['completion_tokens'] == configured_max_output_tokens)


def output_expansion_decision(ceiling_hits):
    """'Multiple' means >=2; prohibit another ceiling increase, not replace cases."""
    return 'STOP_OUTPUT_EXPANSION' if ceiling_hits >= 2 else 'NO_AUTOMATIC_EXPANSION_AUTHORIZED'


def change_output_only(request_bytes):
    original = json.loads(request_bytes)
    require(canonical(original) == request_bytes, 'noncanonical predecessor request')
    require(original['max_tokens'] == 2000, 'unexpected predecessor output ceiling')
    expected_config = {k: v for k, v in original.items() if k not in ('messages', 'response_format')}
    require(expected_config == v1.CONFIG, 'predecessor generation configuration changed')
    changed = deepcopy(original)
    changed['max_tokens'] = 8000
    require([k for k in original if original[k] != changed[k]] == ['max_tokens'],
            'change must be max_tokens only')
    return canonical(changed)


def historical_files():
    hashes = {}
    for name in v4.git('.', 'ls-tree', '-r', '--name-only', START).splitlines():
        data = Path(name).read_bytes()
        original = subprocess.check_output(['git', 'show', START + ':' + name])
        require(data == original, 'historical file changed: ' + name)
        hashes[name] = v4.sha(data)
    return hashes


def diagnose(scientific):
    delivery = read(PRIOR / 'delivery_accounting.json')
    metadata = read(PRIOR / 'run_metadata.json')
    require(metadata['PHASE_4B_LIVE_RUN'] == 'COMPLETE', 'predecessor incomplete')
    require((delivery['assigned_attempts'], delivery['transmitted_attempts'], delivery['provider_calls'])
            == (6, 6, 6), 'predecessor delivery accounting changed')
    require(len(delivery['assignments']) == 6, 'predecessor must have six assignments')
    rows = []
    for assignment, frozen in zip(delivery['assignments'], scientific['attempts']):
        attempt = assignment['design_attempt_id']
        require((attempt, assignment['case_key'], assignment['case_id']) ==
                (frozen['attempt_id'], frozen['case_key'], frozen['case_id']), 'predecessor assignment drift')
        require(assignment['INCREMENTAL_VALUE'] == 'UNADJUDICATED', 'review declaration changed')
        record = read(PRIOR / 'attempts' / attempt / 'record.json')
        runtime = Path(record['runtime_path'])
        raw = (runtime / 'raw_response.json').read_bytes()
        request = (runtime / 'request.json').read_bytes()
        require(v4.sha(raw) == record['raw_response_sha256'], 'raw response custody changed')
        require(v4.sha(request) == frozen['request_sha256'] == record['request_sha256'], 'request custody changed')
        info = metadata_projection(raw)
        configured = json.loads(request)['max_tokens']
        usage = read(PRIOR / 'attempts' / attempt / 'usage.json')
        require(info['model'] == scientific['model'], 'predecessor model changed')
        require((info['prompt_tokens'], info['completion_tokens'], info['total_tokens']) ==
                (usage['provider_prompt_tokens'], usage['provider_completion_tokens'], usage['provider_total_tokens']),
                'provider/runtime usage mismatch')
        require(record['delivery_state'] == assignment['delivery_state'], 'delivery state mismatch')
        require(info['prompt_tokens'] == frozen['OFFICIAL_PROMPT_TOKENS'], 'predecessor prompt count mismatch')
        rows.append(dict(attempt_id=attempt, case_key=frozen['case_key'], case_id=frozen['case_id'],
            delivery_state=record['delivery_state'], configured_max_output_tokens=configured,
            **info, output_ceiling_hit=ceiling_hit(info, configured, record['delivery_state']),
            request_sha256=v4.sha(request), raw_response_sha256=v4.sha(raw),
            runtime_record_sha256=v4.sha((runtime / 'record.json').read_bytes())))
    truncated = [r for r in rows if r['delivery_state'] == 'TRUNCATED']
    justified = len(truncated) == 5 and all(r['configured_max_output_tokens'] == 2000
                                           and r['output_ceiling_hit'] for r in truncated)
    require(justified, 'OUTPUT_BUDGET_REPAIR_JUSTIFIED = NO')
    require(sum(r['prompt_tokens'] for r in rows) == 29549 and
            sum(r['completion_tokens'] for r in rows) == 11499, 'predecessor totals changed')
    return dict(OUTPUT_BUDGET_REPAIR_JUSTIFIED='YES', ceiling_hits=5, assigned_attempts=6,
        EXECUTION_V2_SCIENTIFIC_STATUS='DELIVERY_LIMITED_OUTPUT_CEILING',
        classification_scope='Delivery limitation; not a failed model-capability experiment',
        mechanism='Five finish_reason=length responses each consumed configured max_tokens=2000',
        response_semantics_inspected=False, LOCAL_CLASS_INCREMENTAL_VALUE='UNADJUDICATED', cases=rows)


def generate():
    v4.verify(V4_COMMIT, V4_HASH)
    hashes = historical_files()
    prior_integrity = read(PRIOR / 'integrity_manifest.json')['files']
    v4.verify_files(PRIOR, prior_integrity)
    require({str(p.relative_to(PRIOR)) for p in PRIOR.rglob('*') if p.is_file()} ==
            set(prior_integrity) | {'integrity_manifest.json'}, 'predecessor inventory changed')
    runtime_hashes = read(PRIOR / 'runtime_integrity_manifest.json')['files']
    v4.verify_files(Path('.'), runtime_hashes)
    v3 = read(v4.V3 / 'manifest.json')
    diagnosis = diagnose(v3)
    require([a['case_key'] for a in v3['attempts']] == ['evaluation_capability_' + k for k in COUNTS],
            'six frozen cases/order changed')
    identity = read(v4.V3 / 'custody/identity.json')
    counter = OfficialCounter()
    artifacts = {'diagnosis.json': canonical(diagnosis), 'context_capacity.json': canonical(CAPACITY)}
    rows = []
    for a in v3['attempts']:
        old = (v4.V3 / a['request_path']).read_bytes()
        require(v4.sha(old) == a['request_sha256'], 'frozen request hash changed')
        new = change_output_only(old)
        before, after = json.loads(old), json.loads(new)
        # Recount exact inherited messages using the unchanged V3 tokenizer. The
        # V3 full-request check is applied to the original 2000-token request;
        # the only delta proof above transfers its input accounting to V5.
        measurement = counter.request(before)
        require(all(a[k] == value for k, value in measurement.items()), 'official accounting changed')
        require(counter.encode(after['messages']) == counter.encode(before['messages']), 'token IDs changed')
        require(a['OFFICIAL_PROMPT_TOKENS'] == COUNTS[a['case_key'].removeprefix('evaluation_capability_')],
                'frozen official count changed')
        require(a['schema_unknown_allowance_tokens'] == 1979, 'schema allowance changed')
        require(a['OFFICIAL_PROMPT_TOKENS'] + 1979 <= 12000, 'input budget precheck failure')
        combined = a['OFFICIAL_PROMPT_TOKENS'] + 1979 + 8000
        require(combined <= CAPACITY['conservative_context_capacity_tokens'], 'model context exceeded')
        compacted = Path(a['compacted_packet_path']).read_bytes()
        require(v4.sha(compacted) == a['compacted_packet_sha256'], 'compacted packet changed')
        require(canonical(json.loads(after['messages'][1]['content'])['case_packet']) == compacted,
                'model-visible packet changed')
        source = v1.OUT / 'cases' / a['case_key']
        require(canonical(expand(json.loads(compacted))) == (source / 'packet.json').read_bytes(), 'packet roundtrip changed')
        packet = Packet.model_validate_json((source / 'packet.json').read_bytes())
        require(packet.case_id == a['case_id'] and packet.task == TaskSpec(), 'case/task changed')
        require(v4.sha((source / 'baseline.json').read_bytes()) == a['baseline_sha256'], 'baseline changed')
        require(digest(identity) == a['tokenizer_identity_sha256'], 'tokenizer identity changed')
        name = 'requests/' + a['case_key'] + '.STRUCTURED_CASE.request.json'
        artifacts[name] = new
        row = deepcopy(a)
        row.update(attempt_id=FUTURE_RUN + '/' + a['attempt_id'], design_attempt_id=a['attempt_id'],
            predecessor_request_sha256=a['request_sha256'], request_path=name, request_sha256=v4.sha(new),
            CONFIGURED_OUTPUT_TOKEN_CEILING=8000, SERIALIZED_HTTP_OR_REQUEST_BODY_BYTES=len(new),
            model_configuration={**v3['model_configuration'], 'max_tokens': 8000},
            task_specification_sha256=digest(TaskSpec()), proposal_schema_sha256=v3['proposal_schema_sha256'],
            original_packet_path=str(source / 'packet.json'), original_packet_sha256=digest(packet),
            baseline_path=str(source / 'baseline.json'), influenceability_sha256=digest(packet.influenceability),
            system_prompt_sha256=v4.sha(after['messages'][0]['content'].encode()),
            user_task_prompt_sha256=v4.sha(after['messages'][1]['content'].encode()),
            response_format_sha256=digest(after['response_format']),
            prompt_plus_max_output_tokens=a['OFFICIAL_PROMPT_TOKENS'] + 8000,
            prompt_plus_schema_allowance_plus_max_output_tokens=combined,
            only_request_field_changed='max_tokens', INCREMENTAL_VALUE='UNADJUDICATED')
        # Historical diagnostics referring to old full-request output settings
        # remain in V3; input-only historical ratios/counts stay explicitly bound.
        rows.append(row)
    rate = Decimal('0.15') / Decimal(1000000)
    input_tokens = sum(a['OFFICIAL_PROMPT_TOKENS'] for a in rows)
    cost = dict(input_usd_per_million='0.15', output_usd_per_million='0.15',
        frozen_prompt_tokens=input_tokens, maximum_completion_tokens=6 * 8000,
        maximum_calculated_provider_spend_usd=str(Decimal(input_tokens + 6 * 8000) * rate),
        schema_allowance_reserved_maximum_usd=str(Decimal(input_tokens + 6 * 1979 + 6 * 8000) * rate),
        hard_input_output_ceiling_reservation_per_attempt_usd='0.003',
        hard_input_output_ceiling_reservation_six_attempts_usd='0.018', dollar_ceiling_usd='1.00',
        formula='(29549 + 6 * 8000) * 0.15 / 1000000', provider_invoice_cost=None,
        actual_length_is_efficiency_observation=True)
    artifacts['cost_preflight.json'] = canonical(cost)
    stop_rules = dict(inherited_source=v3['endpoint_and_stop_rules_source'],
        inherited_source_sha256=v3['endpoint_and_stop_rules_sha256'],
        infrastructure_stop='More than two TIMEOUT/PROVIDER_ERROR/OTHER_TECHNICAL_FAILURE attempts stops the pilot',
        input_precheck='Before each call official prompt + 1979 <= 12000; otherwise stop complete run without transmission',
        posthoc_input='Preserve completed response; provider prompt tokens >12000 stops before next call',
        output_expansion=dict(trigger='At least two responses with finish_reason=length and completion_tokens=8000',
            threshold=2, decision='STOP_OUTPUT_EXPANSION', automatic_16000_increase=False,
            effect='Prohibit further output-budget expansion; this flag alone does not skip remaining assigned cases',
            reassess=['output/proposal schema', 'requested number of claims', 'verbosity requirements',
                      'appropriateness of the model/task interface'],
            reassessment_requires_separate_task=True),
        monetary='Before each call committed maximum + 0.003 <= 1.00; failures retain reservation',
        attempts='At most six transmissions, one per assigned case, exact inherited order, no retries or replacements',
        model='Exact pinned model unavailable or substituted: STOP; no fallback')
    artifacts['stop_rules.json'] = canonical(stop_rules)
    plan = dict(run_identity=FUTURE_RUN, run_path=str(FUTURE_PATH), predecessor_run=str(PRIOR),
        overwrite_predecessors=False, assigned_attempts=6, authorized_attempts=0,
        responses_per_case=1, raw_live_attempts=0, deterministic_baseline_calls=0,
        prior_valid_response_pooling='PROHIBITED: prior response is not an independent replicate of this uniform new run',
        run_directory_created=False, **DECLARATIONS)
    artifacts['future_run_plan.json'] = canonical(plan)
    implementation = {str(p): v4.sha(p.read_bytes()) for p in sorted(Path(__file__).parent.glob('*.py'))}
    content_bindings = dict(task_specification=TaskSpec().model_dump(mode='json'),
        task_specification_sha256=digest(TaskSpec()), proposal_schema_path='schemas/phase4_proposal.json',
        proposal_schema_sha256=v3['proposal_schema_sha256'], claim_requirement_registry_sha256=digest(REQUIREMENTS),
        deterministic_validator_sha256=v4.sha(Path('src/evidence_first_soc/model_eval/validation.py').read_bytes()),
        model_eval_implementation_sha256={str(p): v4.sha(p.read_bytes()) for p in
            sorted(Path('src/evidence_first_soc/model_eval').glob('*.py'))},
        endpoint_definitions_path=v3['endpoint_and_stop_rules_source'],
        endpoint_definitions_sha256=v3['endpoint_and_stop_rules_sha256'],
        incremental_value_categories=['NO_INCREMENTAL_VALUE','REDUNDANT_BUT_CORRECT',
            'USEFUL_INCREMENTAL_VALUE','HARMFUL_OR_UNSUPPORTED','AMBIGUOUS'])
    manifest = dict(manifest_version='PHASE_4B_OUTPUT_REPAIR_MANIFEST_V5', previous_head=START,
        previous_v4_manifest_sha256=V4_HASH, inherited_v3_manifest_sha256=v4.V3_SHA256,
        predecessor_run=str(PRIOR), predecessor_run_identity='live_pilot_v1_execution_v2',
        EXECUTION_V2_SCIENTIFIC_STATUS='DELIVERY_LIMITED_OUTPUT_CEILING',
        reason='5/6 responses exhausted configured 2000 output tokens with finish_reason=length; uniform delivery repair only',
        output_ceiling_justification='8000 removes a demonstrated delivery bottleneck; not claimed optimal or sufficient, not model improvement or content tuning',
        exact_generation_change=dict(field='max_tokens', previous=2000, new=8000),
        request_bytes_changed=True, request_byte_change_scope='Only canonical max_tokens numeric value; messages and response_format identical',
        provider=v3['provider'], model=v3['model'], representation='STRUCTURED_CASE_ONLY',
        model_configuration={**v3['model_configuration'], 'max_tokens':8000},
        max_input_tokens=12000, max_output_tokens=8000, schema_allowance_tokens=1979,
        attempt_ceiling=6, responses_per_case=1, dollar_ceiling_usd='1.00', retries=0,
        replacements=0, frontier_calls=0, raw_live_attempts=0, tools=[],
        case_artifact_base='.', request_artifact_base=str(OUT),
        attempts=rows, tokenizer_identity=identity, tokenizer_identity_sha256=digest(identity),
        tokenizer_path=str(v4.V3 / 'custody/tekken.json'), tokenizer_sha256=TOKENIZER_SHA256,
        content_bindings=content_bindings, cost_preflight=cost, stop_rules=stop_rules, future_run_plan=plan,
        historical_file_sha256=hashes, predecessor_runtime_file_sha256=runtime_hashes,
        BASELINE_TAG_SNAPSHOT=v4.tag_snapshot(),
        custody_contract=dict(anchor_required=False, anchor_tag=None,
            reason='Preserve exact V4 historical tag set and verifier without exemptions or historical edits',
            future_prerequisite='Independent full V5 commit and manifest SHA256 supplied by separate live authorization; commit sole parent must equal previous_head',
            current_head_at_launch='Must equal independently authorized V5 preflight commit on required branch',
            required_branch=BRANCH,
            exact_historical_tags='No additions, deletions, moves or reannotations',
            committed_files='Every V5 preflight commit file must match working bytes',
            request_response_bytes='Durably preserve exact canonical transmitted body before send, raw returned bytes before normalization, separate hashes, usage/IDs/timestamps/latency/validation, no credentials',
            runtime_storage='Use ignored runtime storage with tracked audit/hashes; do not weaken .gitignore',
            authorization='This verifier grants no live permission and exposes no transport'),
        implementation_sha256=implementation, artifact_hashes={k:v4.sha(v) for k,v in artifacts.items()},
        **DECLARATIONS)
    artifacts['manifest.json'] = canonical(manifest)
    artifacts['manifest.sha256'] = (digest(manifest) + '\n').encode()
    return artifacts, manifest


def verify_rebuild():
    artifacts, manifest = generate()
    for name, data in artifacts.items():
        require((OUT / name).read_bytes() == data, 'V5 rebuild mismatch: ' + name)
    return manifest


def verify_commit(expected_commit, manifest_sha256):
    require(bool(re.fullmatch('[0-9a-f]{40}', expected_commit)), 'independent full V5 commit pin required')
    require(v4.sha((OUT / 'manifest.json').read_bytes()) == manifest_sha256, 'V5 manifest hash mismatch')
    require(v4.git('.', 'rev-list', '--parents', '-n', '1', expected_commit).split() == [expected_commit, START],
            'V5 commit must have authorized baseline as sole parent')
    for name in v4.git('.', 'ls-tree', '-r', '--name-only', expected_commit).splitlines():
        require(Path(name).read_bytes() == subprocess.check_output(['git','show',expected_commit+':'+name]),
                'V5 commit file changed: ' + name)
    committed = subprocess.check_output(['git','show',expected_commit+':'+str(OUT/'manifest.json')])
    require(committed == (OUT/'manifest.json').read_bytes(), 'V5 manifest not committed at supplied pin')
    manifest = verify_rebuild()
    require(v4.tag_snapshot() == manifest['BASELINE_TAG_SNAPSHOT'], 'historical tag custody changed')
    return dict(V5_COMMIT_BINDING='PASS', V5_MANIFEST_REBUILD='PASS', HISTORICAL_CUSTODY='PASS',
                EXPERIMENTAL_PROVIDER_CALLS=0, AUTHORIZED='NO')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--expected-commit')
    parser.add_argument('--manifest-sha256')
    args = parser.parse_args()
    if args.expected_commit or args.manifest_sha256:
        require(bool(args.expected_commit and args.manifest_sha256) and not args.write, 'both independent pins required')
        print(json.dumps(verify_commit(args.expected_commit, args.manifest_sha256), sort_keys=True))
    elif args.write:
        require(v4.git('.', 'rev-parse', 'HEAD') == START and v4.git('.', 'branch', '--show-current') == BRANCH,
                'required starting HEAD/branch mismatch')
        require(not FUTURE_PATH.exists(), 'future live run already exists')
        artifacts, manifest = generate()
        for name, data in artifacts.items():
            path = OUT / name
            if path.exists():
                require(path.read_bytes() == data, 'refusing to overwrite differing V5 artifact: ' + name)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open('xb') as stream:
                    stream.write(data)
        print(json.dumps(dict(FINALIZED_MANIFEST_V5_SHA256=digest(manifest), EXPERIMENTAL_PROVIDER_CALLS=0)))
    else:
        manifest = verify_rebuild()
        print(json.dumps(dict(FINALIZED_MANIFEST_V5_SHA256=digest(manifest), V5_MANIFEST_REBUILD='PASS', EXPERIMENTAL_PROVIDER_CALLS=0)))
