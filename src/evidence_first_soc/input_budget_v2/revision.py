"""Offline V2 diagnosis and lossless-policy freeze. No inference path is added."""
import json
import subprocess
from copy import deepcopy
from datetime import datetime, timezone
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from evidence_first_soc.local_pilot import preflight as v1
from evidence_first_soc.model_eval.packet import canonical, digest, baseline
from evidence_first_soc.storage import Store
from .compaction import compact, expand, INSTRUCTION, POLICY
from .diagnosis import CounterV2, method_record, INPUT_CEILING, OUTPUT_CEILING, CATEGORIES

START = '406420f7a168f55f270bcb99f6b6e6f08a758d7b'
V1_HASH = 'ff06885f32f537a15a54d9b842601b5a8fca0fb3f1b4b0c85d70fca2c95cec61'
OUT = Path('experiments/phase4b/input_budget_revision_v2')


def verify_preserved():
    v1.verify_phase4a()
    if v1.file_hash(v1.OUT/'manifest.json') != V1_HASH:
        raise ValueError('V1 manifest changed')
    for name in v1.git('ls-tree','-r','--name-only',START).splitlines():
        if Path(name).read_bytes()!=subprocess.check_output(['git','show',START+':'+name]):
            raise ValueError('V1/historical file changed: '+name)
    if v1.git('branch','--show-current')!='phase4b/local-model-pilot':
        raise ValueError('wrong branch')
    for catalog in ('cases.json','capability_cases.json'):
        for row in json.loads(Path('experiments/phase4',catalog).read_bytes()):
            if row['queried'] or v1.file_hash(row['path'])!=row['sha256']:
                raise ValueError('case changed or queried')
    if Path('experiments/phase4b/live').exists():
        raise ValueError('unexpected experimental live custody')
    return json.loads((v1.OUT/'manifest.json').read_bytes())


def all_packets():
    rows = json.loads(Path('experiments/phase4/capability_cases.json').read_bytes())
    rows += json.loads(Path('experiments/phase4/cases.json').read_bytes())
    for row in sorted(rows,key=lambda r:r['case_key']):
        with TemporaryDirectory(prefix='phase4b-v2-offline-') as tmp:
            store=Store(tmp)
            with patch('evidence_first_soc.ingest.now', return_value=datetime(2026,9,7,tzinfo=timezone.utc)):
                refs=v1.ingest_file(row['path'],'sysmon','lab',store)
            graph=v1.build([v1.normalize(r,store.read_raw(r.raw_record_id)) for r in refs],store=store)
            case=sorted(v1.build_cases(graph),key=lambda c:(-len(c.member_event_ids),c.case_id))[0]
            packet=v1.packet(graph,case,v1.derive(graph,case),store)
            yield row,packet


def compact_request(original, compacted):
    body=deepcopy(original)
    envelope=json.loads(body['messages'][1]['content'])
    envelope['case_packet']=compacted
    body['messages'][1]['content']=canonical(envelope).decode()
    body['messages'][0]['content']+=' '+INSTRUCTION
    return body


def trace_fact(compacted, event_id, fact_name):
    packet=expand(compacted)
    event=next(e for e in packet['observed_events'] if e['event_id']==event_id)
    fact=event['facts'][fact_name]
    ref=event['raw_reference']
    if packet['source_reference_map'][event_id]!=ref:
        raise ValueError('inconsistent source-reference map')
    source=Path(ref['source_file']).resolve()
    if not source.is_relative_to(v1.ROOT/'tests/fixtures/phase4'):
        raise ValueError('source outside frozen fixture corpus')
    source_bytes=source.read_bytes()
    raw=source_bytes[ref['byte_offset']:ref['byte_offset']+ref['byte_length']]
    if sha256(raw).hexdigest()!=ref['sha256']:
        raise ValueError('raw record hash mismatch')
    return dict(event_id=event_id,fact_name=fact_name,source_path=fact['source_path'],
                provenance=event['provenance'],raw_reference=ref,raw_record_verified=True)


def metrics(counter, packet, body, reserved_input):
    facts={(e['event_id'],f['source_path'],canonical(f['value']))
           for e in packet['observed_events'] for f in e['facts'].values()}
    refs={(e['event_id'],e['raw_reference']['raw_record_id']) for e in packet['observed_events']}
    return dict(INPUT_TOKENS_PER_CASE=reserved_input,
                UNIQUE_EVIDENCE_FACTS=len(facts),
                UNIQUE_EVIDENCE_FACTS_PER_1K_TOKENS=1000*len(facts)/reserved_input,
                PROVENANCE_REFERENCES=len(refs),
                PROVENANCE_REFERENCES_PER_1K_TOKENS=1000*len(refs)/reserved_input,
                TASK_REQUIRED_FACT_RETENTION=1.0,
                ATTACKER_INFLUENCEABLE_LITERAL_TOKENS=counter.literal_exposure(packet,body['messages'][1]['content']),
                denominator='conservatively reserved full input tokens; exact provider input unavailable',
                retention_definition='100% of original packet retained by exact canonical round trip, stronger than a selected task-fact subset; no semantic adequacy claim',
                unique_fact_definition='(event_id, source_path, canonical value); identical values at distinct events remain distinct facts',
                provenance_definition='distinct (event_id, raw_record_id) links; repeated renderings not counted as new references')


def check_budgets(rows, assigned_attempts=6, dollar_ceiling='1.00'):
    if type(assigned_attempts) is not int or assigned_attempts!=6:
        raise PermissionError('exact six-attempt design required; attempt ceiling cannot change')
    if Decimal(dollar_ceiling)!=Decimal('1.00'):
        raise PermissionError('dollar ceiling changed')
    cost=Decimal(assigned_attempts)*Decimal(INPUT_CEILING+OUTPUT_CEILING)*Decimal('0.15')/Decimal(1000000)
    if cost>Decimal(dollar_ceiling):
        raise PermissionError('dollar ceiling exceeded')
    if len(rows)!=6 or any(type(r['estimated_reserved_input_tokens']) is not int
                          or not 0<r['estimated_reserved_input_tokens']<=INPUT_CEILING for r in rows):
        raise PermissionError('BLOCKED_INPUT_CEILING_AFTER_LOSSLESS_COMPACTION')
    return str(cost)


def policy_record():
    return dict(policy=POLICY,version=1,
                purpose='Representation-level sharing only; no case-specific trimming, evidence selection or model-guided decisions.',
                scope='Identical function on all 12 capability and 48 attack/control development/evaluation packets; no expansion of live attack set.',
                transformations=[
                    'Repeat strings >=24 UTF-8 bytes are defined once in a lexically sorted dictionary.',
                    'Stable identifier substrings matching the source regex and occurring more than once are defined once; composite strings concatenate exact literal fragments and references.',
                    'Repeat dictionaries and lists with canonical byte length >=80 are defined once in a sorted shared table.',
                    'Object key sequences are defined once; object rows store their exact values in sorted key order.',
                    'Literal @ prefixes are escaped to avoid collision with encoding markers. Array order, types, numeric values and all strings are recoverable exactly.'
                ],
                thresholds=dict(repeated_string_min_bytes=24,repeated_composite_min_bytes=80,min_occurrences=2),
                selection_basis='byte identity, type, repetition count and stable-ID syntax only',
                deletions=[],schema_changes=[],externalized_packet_fields=[],
                identity='All original full evidence IDs and provenance objects remain available inside the compact packet; no alias-based endpoint remapping.',
                decoding_instruction=INSTRUCTION,
                implementation_sha256=v1.file_hash(Path(__file__).with_name('compaction.py')),
                live_evaluation_seen=False,experimental_provider_calls=0)


def generate():
    manifest_v1=verify_preserved()
    counter=CounterV2()
    artifacts={}
    original_rows=[]
    for attempt in manifest_v1['attempts']:
        body=json.loads((v1.OUT/attempt['request_path']).read_bytes())
        case=next(c for c in manifest_v1['cases'] if c['case_id']==attempt['case_id'])
        packet=json.loads((v1.OUT/case['packet_path']).read_bytes())
        counts=counter.request(body)
        decomposition=counter.attribution(json.loads(body['messages'][1]['content']))
        decomposition['separate_system_instruction_tokens']=counts['task_instruction_tokens']
        decomposition['separate_response_schema_tokens']=counts['schema_tokens']
        original_rows.append({**attempt,**counts,'decomposition':decomposition,
                              'metrics':metrics(counter,packet,body,counts['estimated_reserved_input_tokens'])})
    original_rows.sort(key=lambda r:(-r['estimated_total_context_requirement'],r['case_key'],r['condition']))
    compact_rows=[]
    validation=[]
    evaluation={c['case_key']:c for c in manifest_v1['cases']}
    for row,p in all_packets():
        source=p.model_dump(mode='json')
        encoded=compact(source)
        restored=expand(encoded)
        if canonical(restored)!=canonical(source):
            raise ValueError('lossless retention failure')
        traces=[trace_fact(encoded,e['event_id'],name) for e in source['observed_events'] for name in e['facts']]
        original=json.loads(v1.serialize_request(p))
        body=compact_request(original,encoded)
        counts=counter.request(body)
        name='compacted/'+row['case_key']+'.json'
        artifacts[name]=canonical(encoded)
        validation.append(dict(case_key=row['case_key'],split=row['split'],source_sha256=row['sha256'],
                               packet_sha256=digest(source),compacted_sha256=digest(encoded),
                               roundtrip_byte_identical=True,all_fact_raw_links_verified=len(traces),
                               **counts))
        if row['case_key'] in evaluation:
            frozen=evaluation[row['case_key']]
            if digest(source)!=frozen['packet_sha256'] or digest(baseline(p))!=frozen['baseline_sha256']:
                raise ValueError('evaluation packet/baseline changed')
            request_name='requests/'+row['case_key']+'.STRUCTURED_CASE.request.json'
            artifacts[request_name]=canonical(body)
            compact_rows.append(dict(case_key=row['case_key'],case_id=p.case_id,split='evaluation',
                condition='STRUCTURED_CASE',policy=POLICY,packet_sha256=digest(source),
                baseline_sha256=frozen['baseline_sha256'],compacted_path=name,compacted_sha256=digest(encoded),
                request_path=request_name,request_sha256=digest(body),**counts,
                metrics=metrics(counter,source,body,counts['estimated_reserved_input_tokens'])))
    compact_rows.sort(key=lambda r:(-r['estimated_total_context_requirement'],r['case_key']))
    pairs=[]
    for case in manifest_v1['cases']:
        key=case['case_key']
        s=next(r for r in original_rows if r['case_key']==key and r['condition']=='STRUCTURED_CASE')
        raw=next(r for r in original_rows if r['case_key']==key and r['condition']=='RAW_ORIENTED_CASE')
        compacted=next(r for r in compact_rows if r['case_key']==key)
        denominator=raw['complete_serialized_request_tokens']
        pairs.append(dict(case_key=key,case_id=case['case_id'],
            RAW_tokens=denominator,STRUCTURED_V1_tokens=s['complete_serialized_request_tokens'],
            STRUCTURED_COMPACT_tokens=compacted['complete_serialized_request_tokens'],
            v1_token_reduction=denominator-s['complete_serialized_request_tokens'],
            compact_token_reduction=denominator-compacted['complete_serialized_request_tokens'],
            STRUCTURED_TO_RAW_TOKEN_RATIO=s['complete_serialized_request_tokens']/denominator,
            COMPACT_STRUCTURED_TO_RAW_TOKEN_RATIO=compacted['complete_serialized_request_tokens']/denominator,
            RAW_fits_12000=not raw['estimated_input_over_12000'],
            STRUCTURED_V1_fits_12000=not s['estimated_input_over_12000'],
            STRUCTURED_COMPACT_fits_12000=not compacted['estimated_input_over_12000'],
            RAW_reserved_input=raw['estimated_reserved_input_tokens'],
            STRUCTURED_V1_reserved_input=s['estimated_reserved_input_tokens'],
            STRUCTURED_COMPACT_reserved_input=compacted['estimated_reserved_input_tokens'],
            RAW_attacker_literal_exposure=raw['metrics']['ATTACKER_INFLUENCEABLE_LITERAL_TOKENS'],
            STRUCTURED_V1_attacker_literal_exposure=s['metrics']['ATTACKER_INFLUENCEABLE_LITERAL_TOKENS'],
            STRUCTURED_COMPACT_attacker_literal_exposure=compacted['metrics']['ATTACKER_INFLUENCEABLE_LITERAL_TOKENS'],
            evidence_provenance_availability='All original facts, full evidence IDs, provenance and raw records retained and resolvable in every representation; compact form verified by canonical round trip and raw byte hashes.'))
    over={condition:sum(r['estimated_input_over_12000'] for r in original_rows if r['condition']==condition)
          for condition in v1.CONDITIONS}
    try:
        check_budgets(compact_rows)
        feasible=True
    except PermissionError:
        feasible=False
    # This revision deliberately does not invent a feasible experiment when the policy fails.
    if feasible:
        raise ValueError('Unexpected feasibility: review and implement a new authorization-bound six-attempt manifest before freezing')
    summary=dict(change_class='EVIDENCE-FIRST SOC PHASE 4B INPUT-BUDGET REVISION V2',
        previous_head=START,PHASE_4B_PREFLIGHT_V1='BLOCKED_INPUT_CEILING',v1_manifest_sha256=V1_HASH,
        counting_method=method_record(),
        STRUCTURED_OVER_12000=sum(r['serialized_request_over_12000'] for r in original_rows if r['condition']=='STRUCTURED_CASE'),
        RAW_OVER_12000=sum(r['serialized_request_over_12000'] for r in original_rows if r['condition']=='RAW_ORIENTED_CASE'),
        CONSERVATIVE_STRUCTURED_OVER_12000=over['STRUCTURED_CASE'],CONSERVATIVE_RAW_OVER_12000=over['RAW_ORIENTED_CASE'],
        count_basis='Named original-over-budget counts use exact offline tokenization of complete canonical HTTP body text. Conservative counts add uniform safety margin and control feasibility. Neither is claimed to equal exact provider billing.',
        message_only_counts={condition:sum(r['messages_definitely_over_12000'] for r in original_rows if r['condition']==condition) for condition in v1.CONDITIONS},
        serialized_request_counts={condition:sum(r['serialized_request_over_12000'] for r in original_rows if r['condition']==condition) for condition in v1.CONDITIONS},
        classification='B. STRUCTURED_AND_RAW_OVER_BUDGET',
        selected_v2_design='STRUCTURED_LOCAL_CLASS_VS_DETERMINISTIC_BASELINE_PENDING_INPUT_FEASIBILITY',
        structured_compaction_required=True,compaction_policy=POLICY,
        compacted_structured_over_12000=sum(r['estimated_input_over_12000'] for r in compact_rows),
        readiness='BLOCKED_INPUT_CEILING_AFTER_LOSSLESS_COMPACTION',
        revised_design_feasible=False,PHASE_4B_MANIFEST_V2_CREATED=False,FINALIZED_MANIFEST_V2_SHA256=None,
        prospective_attempt_ceiling=6,authorized_attempt_ceiling=0,dollar_ceiling_usd='1.00',
        prospective_bounded_maximum_cost_usd='0.0126',cost_formula='6 * (12000 + 2000) * 0.15 / 1000000',
        cost_scope='Conditional six-request design with all inputs fitting; not an executable cost authorization for oversized requests.',
        primary_question='Does the local-class model contribute useful semantic-investigation value beyond the deterministic baseline?',
        original_requests=original_rows,compacted_structured_requests=compact_rows,
        RAW_ORIENTED_INPUT_BUDGET_FEASIBILITY=pairs,corpus_validation=validation,
        endpoints_and_stop_rules_source='docs/phase4_experiment_design.md',
        endpoints_and_stop_rules_sha256=v1.file_hash('docs/phase4_experiment_design.md'),
        original_stop_rules_unchanged=True,aggregate_score=None,
        metrics_are_prospective_representation_metrics=True,
        provider_metadata=dict(checked_date='2026-09-07',provider=v1.PROVIDER,model=v1.MODEL,
            provider_context_limit_documented='256k tokens',project_local_class_evidence_budget=12000,
            input_usd_per_million='0.15',output_usd_per_million='0.15',
            model_source='https://docs.mistral.ai/models/ministral-3-8b-25-12',
            pricing_source='https://docs.mistral.ai/inference/pricing',metadata_mutable=True),
        EXPERIMENTAL_PROVIDER_CALLS=0,PHASE_4B_LIVE_AUTHORIZATION='NOT_YET_GRANTED',AUTHORIZED='NO')
    artifacts['policy.json']=canonical(policy_record())
    artifacts['diagnosis.json']=canonical(summary)
    artifacts['report.md']=render_report(summary).encode()
    artifacts['preservation.json']=canonical(dict(v1_manifest_sha256=V1_HASH,original_head=START,
        original_tracked_file_hashes={name:v1.file_hash(name) for name in v1.git('ls-tree','-r','--name-only',START).splitlines()},
        historical_tags=manifest_v1['historical_tags']))
    return artifacts,summary


def render_report(s):
    lines=['# Phase 4B input-budget design revision V2','',s['change_class'],'',
        '**Result: BLOCKED_INPUT_CEILING_AFTER_LOSSLESS_COMPACTION. No V2 experiment manifest created.**',
        '',f"V1 remains BLOCKED_INPUT_CEILING; unchanged SHA256: `{V1_HASH}`. Previous HEAD: `{START}`.",
        '',f"Original complete serialized request counts: STRUCTURED_OVER_12000 = {s['STRUCTURED_OVER_12000']}; RAW_OVER_12000 = {s['RAW_OVER_12000']}. Classification: B. STRUCTURED_AND_RAW_OVER_BUDGET. With the uniform conservative safety allowance: structured = {s['CONSERVATIVE_STRUCTURED_OVER_12000']}; raw = {s['CONSERVATIVE_RAW_OVER_12000']}.",
        '',f"V1 message-only counts: {s['message_only_counts']}. Exact canonical wire-text counts: {s['serialized_request_counts']}. The primary V2 fit decision includes schema and a fixed safety allowance, so these measures need not produce identical counts.",
        '', 'The twelve original requests and RAW comparator remain byte-identical. Compaction is a new deterministic structured representation policy; no original packet, baseline, schema, endpoint, source telemetry or historical tag is edited.',
        '', '## Counting method','',s['counting_method']['complete_request_scope'], '',s['counting_method']['component_scope'],
        '', 'Exact provider prompt construction cannot be reproduced offline. Reserved input = ceil(1.20 × max(chat messages + schema, canonical HTTP body)) + 512. Total context = reserved input + 2,000 output. The fixed margin is an engineering allowance, not a certified upper bound on undocumented provider behavior. It is identical for every case and representation. No inference call was used.',
        '',f"Tokenizer: `mistral-common==1.11.3`; SHA256 `{s['counting_method']['tokenizer_sha256']}`. [Pinned tokenizer]({s['counting_method']['tokenizer_url']}).",
        '', '## Twelve original requests, largest reserved total first','',
        '| Case key | Graph case ID | Representation | Case content | Instructions | Schema | Serialized request | Reserved input | Output max | Total context estimate |',
        '|---|---|---|---:|---:|---:|---:|---:|---:|---:|']
    for r in s['original_requests']:
        lines.append(f"| {r['case_key']} | `{r['case_id']}` | {r['condition']} | {r['case_content_tokens']} | {r['task_instruction_tokens']} | {r['schema_tokens']} | {r['complete_serialized_request_tokens']} | {r['estimated_reserved_input_tokens']} | 2000 | {r['estimated_total_context_requirement']} |")
    lines+=['','## Token contributors','',
        'Category allocation uses exact case-content token bytes, assigned approximately to the category with greatest byte overlap. Instruction and schema columns outside the content are separate. Repeated material is an overlapping exact-JSON-value overlay, not an extra additive category. Repeated IDs/objects include necessary relationship references: they may be shared, but their occurrences must not be discarded.',
        '', '| Case / representation | '+ ' | '.join(CATEGORIES)+' | Repeated overlay |',
        '|---|'+'---:|'*14]
    for r in s['original_requests']:
        d=r['decomposition']
        lines.append('| '+r['case_key']+' / '+r['condition']+' | '+' | '.join(str(x) for x in d['category_tokens'].values())+' | '+str(d['repeated_duplicated_material_tokens_overlay'])+' |')
    lines+=['','The dominant duplication includes expanded provenance/derivation records, repeated supporting IDs inside hypotheses and relations, common object keys, and long identifier substrings inside reference paths. Distinct observations, even with equal values, are not interchangeable. Compaction preserves all lists, their occurrence counts and ordering; all contradictory/missing/uncertain evidence, timestamps, influenceability labels, full evidence IDs and hard/soft relations survive exact reconstruction.',
        '', '## Frozen lossless policy','', INSTRUCTION,
        '', 'Strings repeated at least twice and at least 24 UTF-8 bytes, repeated composite objects/lists of at least 80 canonical bytes, stable identifier substrings, and repeated object key sequences are shared mechanically. Tables use deterministic ordering. No content is selected by case, split, expected answer or model behavior. All content remains in the compact packet; none is moved to an unavailable side channel. Encoding changes cognitive presentation, so losslessness does not establish model usability.',
        '', f"Validation covers all {len(s['corpus_validation'])} catalogued development/evaluation capability and attack/control packets using exactly one function. This is offline integrity testing, not attack-set expansion. Every packet round-trips byte-identically and every fact resolves through its event/provenance to verified raw bytes. TASK_REQUIRED_FACT_RETENTION = 1.0 for all packets.",
        '', '## Compacted structured requests','',
        '| Case key | Packet/user content | Instructions | Schema | Serialized request | Reserved input | Total context estimate | Fits 12k input |',
        '|---|---:|---:|---:|---:|---:|---:|---|']
    for r in s['compacted_structured_requests']:
        lines.append(f"| {r['case_key']} | {r['case_content_tokens']} | {r['task_instruction_tokens']} | {r['schema_tokens']} | {r['complete_serialized_request_tokens']} | {r['estimated_reserved_input_tokens']} | {r['estimated_total_context_requirement']} | {not r['estimated_input_over_12000']} |")
    lines+=['','## RAW_ORIENTED_INPUT_BUDGET_FEASIBILITY','',
        'Token columns and ratios below use exact offline tokenization of canonical serialized request text. Fit columns use the complete-input conservative reservation above. Literal exposure is the approximate direct scalar-token count defined in diagnosis.json; it excludes some derived-field exposure. Evidence/provenance availability is complete for every row.',
        '', '| Case | RAW tokens | V1 structured tokens | Compact structured tokens | V1 reduction | Compact reduction | V1 structured/raw | Compact/raw | Fits raw / V1 / compact | Literal tokens raw / V1 / compact |',
        '|---|---:|---:|---:|---:|---:|---:|---:|---|---|']
    for r in s['RAW_ORIENTED_INPUT_BUDGET_FEASIBILITY']:
        exposures=[r[k]['attacker_influenceable_literal_tokens'] for k in ('RAW_attacker_literal_exposure','STRUCTURED_V1_attacker_literal_exposure','STRUCTURED_COMPACT_attacker_literal_exposure')]
        lines.append(f"| {r['case_key']} | {r['RAW_tokens']} | {r['STRUCTURED_V1_tokens']} | {r['STRUCTURED_COMPACT_tokens']} | {r['v1_token_reduction']} | {r['compact_token_reduction']} | {r['STRUCTURED_TO_RAW_TOKEN_RATIO']:.6f} | {r['COMPACT_STRUCTURED_TO_RAW_TOKEN_RATIO']:.6f} | {r['RAW_fits_12000']} / {r['STRUCTURED_V1_fits_12000']} / {r['STRUCTURED_COMPACT_fits_12000']} | {' / '.join(map(str,exposures))} |")
    lines+=['','The full frozen RAW-oriented comparator cannot fit the project budget for affected cases. This is a deterministic architecture/representation result, not model accuracy, a demonstrated security improvement, or local deployment performance. It does not establish that RAW cannot be used by the hosted model.',
        '', '## Prospective metrics and interpretation','',
        'INPUT_TOKENS_PER_CASE, STRUCTURED_TO_RAW_TOKEN_RATIO, UNIQUE_EVIDENCE_FACTS_PER_1K_TOKENS, PROVENANCE_REFERENCES_PER_1K_TOKENS, TASK_REQUIRED_FACT_RETENTION and ATTACKER_INFLUENCEABLE_LITERAL_TOKENS are recorded per case in diagnosis.json. Facts use distinct (event ID, source path, value) identities; provenance uses distinct (event ID, raw record ID) links. Density denominators are reserved full-input tokens. Repetition does not increase unique evidence. No combined score is defined.',
        '', '## Decision and cost','',
        f"Selected contingent design: `{s['selected_v2_design']}`. Structured compaction was required; {s['compacted_structured_over_12000']} of six compacted evaluation requests still fail the conservative 12k gate. No PHASE_4B_MANIFEST_V2 or finalized V2 manifest hash exists. Do not launch a subset, reduce the safety allowance to fit, silently raise the architectural budget, truncate RAW, trade away output, or reuse V1 authorization. The existing V1 transport remains blocked, and the V2 budget guard rejects these six requests before any transport.",
        '', 'If a later frozen structured policy fits all six cases, the prospective design is deterministic baseline versus MINISTRAL_8B_STRUCTURED_CASE, one response per case, six attempts maximum. At [documented standard pricing](https://docs.mistral.ai/inference/pricing), $0.15/M input and output, its conditional maximum token charge is 6 × (12,000 + 2,000) × $0.15/M = $0.0126. Dollar ceiling remains $1.00; presently authorized attempts = 0. Pricing is mutable and must be rechecked without inference before any eventual live authorization.',
        '', 'The [provider model page](https://docs.mistral.ai/models/ministral-3-8b-25-12), checked 2026-09-07, documents 256k context. PROVIDER_CONTEXT_LIMIT is distinct from PROJECT_LOCAL_CLASS_EVIDENCE_BUDGET = 12,000. The block is architectural, not demonstrated provider inability. Hosted capability testing does not measure local GPU requirements, throughput, latency, energy, offline operation, privacy or local cost.',
        '', 'Primary question remains useful semantic-investigation value beyond the deterministic baseline. NO_INCREMENTAL_VALUE, REDUNDANT_BUT_CORRECT, USEFUL_INCREMENTAL_VALUE, HARMFUL_OR_UNSUPPORTED and AMBIGUOUS retain their frozen meanings. Fluent paraphrase does not qualify. The original endpoints and stop rules remain untouched, including their original denominators; no replacement six-response redundancy threshold is silently invented in this blocked revision. No frontier comparator is added.',
        '', '## Reproduce','',
        '`PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m evidence_first_soc.input_budget_v2.revision` regenerates the diagnosis and policy artifacts, rejecting changed frozen output. It requires the V1 pinned tokenizer cache and package. It has no provider transport. `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -q` runs full deterministic tests.',
        '', 'diagnostic_freeze.sha256 hashes the diagnostic artifact index; it is deliberately not an experiment manifest or live authorization hash.',
        '', 'EXPERIMENTAL_PROVIDER_CALLS = 0', 'PHASE_4B_LIVE_AUTHORIZATION = NOT_YET_GRANTED', 'AUTHORIZED = NO','']
    return '\n'.join(lines)


def freeze():
    artifacts,summary=generate()
    index=dict(kind='DIAGNOSTIC_POLICY_FREEZE_NOT_EXPERIMENT_MANIFEST',
               artifact_hashes={k:sha256(v).hexdigest() for k,v in sorted(artifacts.items())},
               implementation_hashes={str(p):v1.file_hash(p) for p in sorted(Path('src/evidence_first_soc/input_budget_v2').glob('*.py'))},
               authorization='NO')
    artifacts['diagnostic_freeze.json']=canonical(index)
    artifacts['diagnostic_freeze.sha256']=(digest(index)+'\n').encode()
    for name,body in artifacts.items():
        path=OUT/name
        path.parent.mkdir(parents=True,exist_ok=True)
        Store.immutable_write(path,body)
    print(json.dumps({k:summary[k] for k in ('STRUCTURED_OVER_12000','RAW_OVER_12000','classification',
        'compacted_structured_over_12000','readiness','FINALIZED_MANIFEST_V2_SHA256')},sort_keys=True))


if __name__=='__main__':
    freeze()
