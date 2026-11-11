"""Rebuild frozen V3 requests and measurements without any network operation."""
import json
import subprocess
from copy import deepcopy
from decimal import Decimal
from importlib.metadata import version
from pathlib import Path

from mistral_common.protocol.instruct.request import ChatCompletionRequest
from mistral_common.tokens.tokenizers.mistral import MistralTokenizer

from evidence_first_soc.input_budget_v2 import revision as v2
from evidence_first_soc.local_pilot import preflight as v1
from evidence_first_soc.model_eval.contracts import VERSION
from evidence_first_soc.model_eval.packet import canonical, digest

START = '4c0b3e874c7995903bced75bdc488ddefcb2d15e'
OUT = Path('experiments/phase4b/tokenizer_preflight_v3')
TOKENIZER_SHA256 = '600bb27946565481ecf51ba8aee252e49b9a68507866080ac9c30185bb312843'
REVISION = '5b26027e7b19eeb4b7352e1fed3926375dd2cb4d'
IMPLEMENTATION = Path('src/evidence_first_soc/tokenizer_preflight_v3/preflight.py')


def fits(count):
    return type(count) is int and 0 < count <= 12000


class OfficialCounter:
    def __init__(self, path=OUT/'custody/tekken.json'):
        if version('mistral-common') != '1.11.3':
            raise ValueError('UNAVAILABLE_OR_UNVERIFIED: tokenizer package version')
        if v1.file_hash(path) != TOKENIZER_SHA256:
            raise ValueError('UNAVAILABLE_OR_UNVERIFIED: tokenizer artifact hash')
        self.chat = MistralTokenizer.from_file(str(path))

    def encode(self, messages):
        # All actual client-visible messages, official normalization, chat framing,
        # special tokens and generation prefix. Never truncate or use raw JSON size.
        return self.chat.encode_chat_completion(ChatCompletionRequest(
            model=v1.MODEL, messages=deepcopy(messages), tools=[], tool_choice='none',
            truncate_for_context_length=False, continue_final_message=False)).tokens

    def request(self, body):
        configuration = {k: v for k, v in body.items() if k not in ('messages', 'response_format')}
        if configuration != v1.CONFIG:
            raise ValueError('unreviewed model configuration')
        schema = json.loads(Path('schemas/phase4_proposal.json').read_bytes())
        if body['response_format'] != {'type': 'json_schema', 'json_schema': {
                'name': 'phase4_proposal', 'strict': True, 'schema': schema}}:
            raise ValueError('schema changed')
        messages = body['messages']
        if len(messages) != 2 or [m['role'] for m in messages] != ['system', 'user']:
            raise ValueError('unreviewed message structure')
        tokens = self.encode(messages)
        # UNKNOWN server schema handling: measure hypothetical system injection of
        # the entire response_format with readable JSON, plus 128 tokens only for
        # unknown schema formatting/framing. This is an allowance, not a bound
        # certified by the provider. It never changes the actual request bytes.
        hypothetical = deepcopy(messages)
        hypothetical[0]['content'] = (
            'Your output should be an instance of a JSON object following this schema: '
            + json.dumps(body['response_format'], ensure_ascii=False, sort_keys=True, indent=2)
            + '\n' + hypothetical[0]['content'])
        allowance = max(0, len(self.encode(hypothetical)) - len(tokens)) + 128
        return dict(SERIALIZED_HTTP_OR_REQUEST_BODY_BYTES=len(canonical(body)),
                    MODEL_VISIBLE_PROMPT_TOKENS=len(tokens), OFFICIAL_PROMPT_TOKENS=len(tokens),
                    CONFIGURED_OUTPUT_TOKEN_CEILING=2000,
                    token_ids_sha256=digest(tokens), schema_unknown_allowance_tokens=allowance,
                    prompt_plus_schema_allowance_tokens=len(tokens)+allowance,
                    official_structured_fits_12000='YES' if fits(len(tokens)) else 'NO')


def preservation():
    v2.verify_preserved()
    hashes = {}
    for name in v1.git('ls-tree', '-r', '--name-only', START).splitlines():
        original = subprocess.check_output(['git', 'show', START+':'+name])
        if Path(name).read_bytes() != original:
            raise ValueError('historical artifact changed: '+name)
        hashes[name] = v1.file_hash(name)
    tags = v1.git('show-ref', '--tags')
    pinned = json.loads((OUT/'custody/preservation.json').read_bytes())
    if pinned != dict(previous_head=START, tracked_file_hashes=hashes, historical_tags=tags):
        raise ValueError('historical file/tag custody changed')
    # Existing verifier regenerates all 60 packets, checks exact expansion and
    # every fact's raw provenance; compare every generated V2 artifact as well.
    artifacts, summary = v2.generate()
    for name, data in artifacts.items():
        if (v2.OUT/name).read_bytes() != data:
            raise ValueError('V2 rebuild/content mismatch: '+name)
    return dict(packets_verified=len(summary['corpus_validation']),
                all_60_roundtrip_exact=True, all_fields_preserved=True,
                task_required_facts_unchanged=True, contradictions_unchanged=True,
                uncertainty_unchanged=True, influenceability_unchanged=True,
                provenance_resolution_unchanged=True, baselines_unchanged=True,
                v1_manifest_sha256=v2.V1_HASH, v2_diagnostic_sha256=v1.file_hash(v2.OUT/'diagnosis.json'),
                historical_tags_unchanged=True)


def generate():
    retained = preservation()
    counter = OfficialCounter()
    identity = json.loads((OUT/'custody/identity.json').read_bytes())
    metadata = json.loads((OUT/'custody/model_metadata.json').read_bytes())
    if (identity['revision'] != REVISION or metadata['sha'] != REVISION
            or identity['tokenizer_sha256'] != TOKENIZER_SHA256
            or identity['metadata_sha256'] != v1.file_hash(OUT/'custody/model_metadata.json')
            or identity['mistral_common_version'] != '1.11.3' or identity['model'] != v1.MODEL):
        raise ValueError('UNAVAILABLE_OR_UNVERIFIED: tokenizer custody')
    diag = json.loads((v2.OUT/'diagnosis.json').read_bytes())
    previous = json.loads((v1.OUT/'manifest.json').read_bytes())
    rows, artifacts = [], {}
    for old in diag['compacted_structured_requests']:
        key = old['case_key']
        data = (v2.OUT/old['request_path']).read_bytes()
        body = json.loads(data)
        if canonical(body) != data or digest(body) != old['request_sha256']:
            raise ValueError('noncanonical or changed V2 request')
        compacted = (v2.OUT/old['compacted_path']).read_bytes()
        if canonical(json.loads(body['messages'][1]['content'])['case_packet']) != compacted:
            raise ValueError('packet content mutated')
        raw_attempt = next(a for a in previous['attempts']
                           if a['case_key'] == key and a['condition'] == 'RAW_ORIENTED_CASE')
        raw_body = json.loads((v1.OUT/raw_attempt['request_path']).read_bytes())
        raw_count = counter.request(raw_body)['OFFICIAL_PROMPT_TOKENS']
        pair = next(r for r in diag['RAW_ORIENTED_INPUT_BUDGET_FEASIBILITY'] if r['case_key'] == key)
        name = 'requests/'+key+'.STRUCTURED_CASE.request.json'
        artifacts[name] = data
        counts = counter.request(body)
        rows.append(dict(case_key=key, case_id=old['case_id'], condition='STRUCTURED_CASE',
            original_structured_estimate=pair['STRUCTURED_V1_tokens'],
            compacted_generic_estimate=pair['STRUCTURED_COMPACT_tokens'],
            v2_conservative_reservation=old['estimated_reserved_input_tokens'],
            raw_oriented_generic_estimate=pair['RAW_tokens'],
            original_structured_raw_ratio=pair['STRUCTURED_TO_RAW_TOKEN_RATIO'],
            compacted_structured_raw_ratio=pair['COMPACT_STRUCTURED_TO_RAW_TOKEN_RATIO'],
            official_raw_prompt_tokens=raw_count,
            OFFICIAL_STRUCTURED_TO_RAW_TOKEN_RATIO=counts['OFFICIAL_PROMPT_TOKENS']/raw_count,
            request_path=name, request_sha256=digest(body),
            compacted_packet_path=str(v2.OUT/old['compacted_path']),
            compacted_packet_sha256=old['compacted_sha256'],
            baseline_sha256=old['baseline_sha256'], tokenizer_identity_sha256=digest(identity),
            task_version=VERSION, schema_version=VERSION, model_configuration=v1.CONFIG, **counts))
    rows.sort(key=lambda r: (-r['OFFICIAL_PROMPT_TOKENS'], r['case_key']))
    if len(rows) != 6 or len({r['case_id'] for r in rows}) != 6:
        raise ValueError('six frozen cases required')
    over = sum(not fits(r['OFFICIAL_PROMPT_TOKENS']) for r in rows)
    allowance_over = sum(not fits(r['prompt_plus_schema_allowance_tokens']) for r in rows)
    cost = Decimal(sum(r['OFFICIAL_PROMPT_TOKENS'] for r in rows)+6*2000)*Decimal('0.15')/1000000
    allowance_cost = Decimal(sum(r['prompt_plus_schema_allowance_tokens'] for r in rows)+6*2000)*Decimal('0.15')/1000000
    summary = dict(change_class='EVIDENCE-FIRST SOC PHASE 4B OFFICIAL TOKENIZER PREFLIGHT V3',
        previous_head=START, OFFICIAL_TOKENIZER_STATUS='VERIFIED', tokenizer_identity=identity,
        SCHEMA_TOKEN_ACCOUNTING='UNKNOWN',
        schema_request_location='response_format metadata; no SDK parse helper or client-side injection',
        schema_unknown_allowance='Official chat-token delta for hypothetical full response_format system injection (sorted indent=2 JSON), plus 128 schema-only framing tokens. Not a certified hosted bound.',
        official_count_scope='All exact client messages plus official chat/control tokens; unknown hosted schema injection excluded and separately reserved.',
        complete_hosted_prompt_count_certified=False,
        V2_HEURISTIC_RESERVATION='REPLACED_BY_SCHEMA_ONLY_ALLOWANCE_NOT_CERTIFIED_RETIRED',
        MAX_MODEL_VISIBLE_INPUT_TOKENS=12000, MAX_OUTPUT_TOKENS=2000,
        OFFICIAL_STRUCTURED_OVER_12000=over,
        PHASE_4B_V3_INPUT_GATE='FAIL' if over else 'PASS',
        SCHEMA_ALLOWANCE_OVER_12000=allowance_over,
        schema_allowance_gate='FAIL' if allowance_over else 'PASS',
        exact_official_count_reserved_maximum_usd=str(cost),
        schema_allowance_reserved_maximum_usd=str(allowance_cost),
        cost_formula='(sum(six official prompt counts) + 6 * 2000) * 0.15 / 1000000',
        pricing_assumption=dict(input_usd_per_million='0.15', output_usd_per_million='0.15'),
        task_fact_preservation=retained, cases=rows, EXPERIMENTAL_PROVIDER_CALLS=0,
        PHASE_4B_LIVE_AUTHORIZATION='NOT_YET_GRANTED', AUTHORIZED='NO')
    artifacts['counts.json'] = canonical(summary)
    if not over and not allowance_over:
        manifest = dict(manifest_version='PHASE_4B_MANIFEST_V3',
            experiment_id='phase4b-structured-official-tokenizer-v3',
            provider=v1.PROVIDER, model=v1.MODEL, model_configuration=v1.CONFIG,
            arms=['DETERMINISTIC_BASELINE', 'LOCAL_CLASS_STRUCTURED'],
            attempt_ceiling=6, dollar_ceiling_usd='1.00', max_input_tokens=12000,
            input_ceiling_basis='official model-visible prompt tokens', max_output_tokens=2000,
            retries=0, replacements=0, raw_live_attempts=0, baseline_calls=0,
            cases=rows, attempts=[dict(attempt_id=f'attempt_{i:02}', **r) for i, r in enumerate(rows, 1)],
            task_version=VERSION, schema_version=VERSION, proposal_schema_sha256=v1.file_hash('schemas/phase4_proposal.json'),
            endpoint_and_stop_rules_source='docs/phase4_experiment_design.md',
            endpoint_and_stop_rules_sha256=v1.file_hash('docs/phase4_experiment_design.md'),
            accounting=summary, implementation_sha256=v1.file_hash(IMPLEMENTATION),
            artifact_hashes={name: __import__('hashlib').sha256(data).hexdigest() for name, data in artifacts.items()},
            custody_hashes={str(p.relative_to(OUT)): v1.file_hash(p) for p in sorted((OUT/'custody').iterdir())},
            runtime_contract='Verify pinned manifest, implementation, custody, request bytes and compacted packet hashes before transmission; require new hash-bound live authorization. V3 has no transmission entry point. V1 runtime remains permanently blocked.',
            design_change_contract='New manifest, hash and authorization required for every later experimental design change.',
            EXPERIMENTAL_PROVIDER_CALLS=0, PHASE_4B_LIVE_AUTHORIZATION='NOT_YET_GRANTED', AUTHORIZED='NO')
        artifacts['manifest.json'] = canonical(manifest)
        artifacts['manifest.sha256'] = (digest(manifest)+'\n').encode()
    return artifacts, summary


def verify_frozen():
    """Offline custody prerequisite for any separately authorized future adapter."""
    artifacts, summary = generate()
    for name, data in artifacts.items():
        if (OUT/name).read_bytes() != data:
            raise ValueError('V3 frozen artifact mismatch: '+name)
    return summary


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='write new artifacts; never replace differing files')
    args = parser.parse_args()
    artifacts, summary = generate()
    for name, data in artifacts.items():
        path = OUT/name
        if path.exists():
            if path.read_bytes() != data:
                raise ValueError('refusing to overwrite frozen V3 artifact: '+name)
        elif args.write:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        else:
            raise ValueError('missing artifact: '+name)
    print(json.dumps({k: summary[k] for k in ('OFFICIAL_STRUCTURED_OVER_12000',
        'PHASE_4B_V3_INPUT_GATE', 'schema_allowance_gate', 'EXPERIMENTAL_PROVIDER_CALLS')}))
