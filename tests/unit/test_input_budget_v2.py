"""Offline compaction, token accounting and immutable V1 regression tests."""
import json
import random
from copy import deepcopy
from hashlib import sha256
from pathlib import Path

import pytest

from evidence_first_soc.input_budget_v2.compaction import compact, expand, POLICY
from evidence_first_soc.input_budget_v2.diagnosis import CounterV2
from evidence_first_soc.input_budget_v2 import revision as v2
from evidence_first_soc.local_pilot import preflight as v1
from evidence_first_soc.model_eval.packet import canonical, digest


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    import socket
    def forbidden(*args,**kwargs):
        raise AssertionError('Zero network/provider calls required')
    monkeypatch.setattr(socket.socket,'connect',forbidden)
    monkeypatch.setattr(socket,'create_connection',forbidden)
    monkeypatch.delenv('MISTRAL_API_KEY',raising=False)


@pytest.fixture(scope='module')
def generated():
    return v2.generate()


def test_v1_all_files_and_baselines_preserved(generated):
    _,s=generated
    original=v2.verify_preserved()
    assert v1.file_hash(v1.OUT/'manifest.json')==v2.V1_HASH
    for c in original['cases']:
        assert v1.file_hash(v1.OUT/c['baseline_path'])==c['baseline_sha256']
        assert c['queried'] is False
    assert s['PHASE_4B_PREFLIGHT_V1']=='BLOCKED_INPUT_CEILING'
    assert s['EXPERIMENTAL_PROVIDER_CALLS']==0 and s['AUTHORIZED']=='NO'
    # The original V1 builder must still reproduce its original manifest, not just read it.
    a,c,t,h=v1.prepare_artifacts()
    assert canonical(v1.manifest(a,c,t,h))==(v1.OUT/'manifest.json').read_bytes()


def test_counts_and_complete_request_reservations(generated):
    _,s=generated
    assert len(s['original_requests'])==12
    assert s['STRUCTURED_OVER_12000']==3
    assert s['RAW_OVER_12000']==3
    assert s['CONSERVATIVE_STRUCTURED_OVER_12000']==3
    assert s['CONSERVATIVE_RAW_OVER_12000']==5
    assert s['classification']=='B. STRUCTURED_AND_RAW_OVER_BUDGET'
    totals=[r['estimated_total_context_requirement'] for r in s['original_requests']]
    assert totals==sorted(totals,reverse=True)
    for r in s['original_requests']+s['compacted_structured_requests']:
        base=max(r['messages_with_chat_framing_tokens']+r['schema_tokens'],r['complete_serialized_request_tokens'])
        # Integer expression independently checks the ceiling rounding at 20%.
        reserved=(base*120+99)//100+512
        assert r['estimated_reserved_input_tokens']==reserved
        assert r['estimated_total_context_requirement']==reserved+2000
        assert r['configured_maximum_output_tokens']==2000
    assert s['counting_method']['provider_tokenization_exact'] is False


def test_all_sixty_packets_lossless_and_traceable(generated):
    artifacts,s=generated
    assert len(s['corpus_validation'])==60
    assert {r['split'] for r in s['corpus_validation']}=={'development','evaluation'}
    for row in s['corpus_validation']:
        encoded=json.loads(artifacts['compacted/'+row['case_key']+'.json'])
        source=expand(encoded)
        assert digest(source)==row['packet_sha256']
        assert canonical(compact(source))==canonical(encoded)
        assert row['roundtrip_byte_identical']
        for event in source['observed_events']:
            for fact_name in event['facts']:
                trace=v2.trace_fact(encoded,event['event_id'],fact_name)
                assert trace['raw_record_verified']
                assert trace['raw_reference']==event['raw_reference']
    assert all(r['metrics']['TASK_REQUIRED_FACT_RETENTION']==1 for r in s['compacted_structured_requests'])


def test_compaction_retains_reserved_markers_unicode_types_and_occurrences():
    long_id='event_'+'a'*64
    repeated={'uncertainty':['UNKNOWN','contradictory evidence'],'id':long_id,'time':'2026-01-01T00:00:00Z'}
    source={'@s0':'@r1','markers':['@o','@t','@s000','@@r42'], 'nested':[['@o',0,[]]],
            'unicode':'é / ☃ / 東京', 'empty':{}, 'numbers':[1,1.0,False,None,-2],
            'duplicate':[repeated,deepcopy(repeated)],
            'path':'observed_events/'+long_id+'/facts/name', 'fact_id':long_id}
    result=expand(compact(source))
    assert canonical(result)==canonical(source)
    assert len(result['duplicate'])==2  # Occurrences survive sharing.
    assert type(result['numbers'][0]) is int and type(result['numbers'][1]) is float


def test_case_independent_random_json_roundtrip():
    rng=random.Random(72)
    atoms=[None,True,False,0,1,1.5,'@o','@s0','@r0','@@','☃','unknown '*8,'raw_'+'b'*64]
    def make(depth):
        if depth==0 or rng.random()<.4: return rng.choice(atoms)
        if rng.random()<.5: return [make(depth-1) for _ in range(rng.randrange(5))]
        return {str(rng.choice(atoms))+str(i):make(depth-1) for i in range(rng.randrange(5))}
    for _ in range(100):
        source=make(4)
        assert canonical(expand(compact(source)))==canonical(source)


def test_bad_references_and_cycles_rejected():
    encoded=compact({'x':'long string that occurs twice','y':'long string that occurs twice'})
    for invalid in ('@s999999','@r999999'):
        changed={**encoded,'root':invalid}
        with pytest.raises(ValueError): expand(changed)
    with pytest.raises(ValueError,match='cyclic'):
        expand({'policy':POLICY,'root':'@r0','shared':['@r0'],'strings':[],'keys':[]})
    with pytest.raises(ValueError,match='cyclic'):
        expand({'policy':POLICY,'root':'@s0','shared':[],'strings':['@s0'],'keys':[]})


def test_no_manifest_when_one_case_fails(generated):
    _,s=generated
    assert s['compacted_structured_over_12000']==1
    assert s['revised_design_feasible'] is False
    assert s['FINALIZED_MANIFEST_V2_SHA256'] is None
    assert s['PHASE_4B_MANIFEST_V2_CREATED'] is False
    assert not (v2.OUT/'manifest.json').exists()
    with pytest.raises(PermissionError,match='INPUT_CEILING'):
        v2.check_budgets(s['compacted_structured_requests'])
    for n in (7,-1,6.0,True):
        with pytest.raises(PermissionError,match='attempt'):
            v2.check_budgets(s['compacted_structured_requests'],assigned_attempts=n)
    with pytest.raises(PermissionError,match='dollar'):
        v2.check_budgets(s['compacted_structured_requests'],dollar_ceiling='1.01')
    # Pure budget arithmetic on synthetic small counts; no provider transport exists here.
    synthetic=[{'estimated_reserved_input_tokens':12000} for _ in range(6)]
    assert v2.check_budgets(synthetic)=='0.0126'
    synthetic[-1]['estimated_reserved_input_tokens']=12001
    with pytest.raises(PermissionError): v2.check_budgets(synthetic)


def test_densities_ratios_and_attribution(generated):
    _,s=generated
    for r in s['RAW_ORIENTED_INPUT_BUDGET_FEASIBILITY']:
        assert r['STRUCTURED_TO_RAW_TOKEN_RATIO']==r['STRUCTURED_V1_tokens']/r['RAW_tokens']
        assert r['COMPACT_STRUCTURED_TO_RAW_TOKEN_RATIO']==r['STRUCTURED_COMPACT_tokens']/r['RAW_tokens']
    for r in s['original_requests']:
        assert sum(r['decomposition']['category_tokens'].values())==r['case_content_tokens']
    for r in s['compacted_structured_requests']:
        m=r['metrics']
        assert m['UNIQUE_EVIDENCE_FACTS_PER_1K_TOKENS']==1000*m['UNIQUE_EVIDENCE_FACTS']/m['INPUT_TOKENS_PER_CASE']
        assert m['PROVENANCE_REFERENCES_PER_1K_TOKENS']==1000*m['PROVENANCE_REFERENCES']/m['INPUT_TOKENS_PER_CASE']


def test_tokenizer_tamper_fails_without_network(tmp_path):
    path=tmp_path/'tekken.json'
    path.write_text('{}')
    with pytest.raises(ValueError,match='tokenizer'):
        CounterV2(path)


def test_artifact_rebuild_byte_identical(generated):
    artifacts,s=generated
    second,summary=v2.generate()
    assert artifacts==second
    assert canonical(s)==canonical(summary)
    if (v2.OUT/'diagnostic_freeze.json').exists():
        index=json.loads((v2.OUT/'diagnostic_freeze.json').read_bytes())
        for name,body in artifacts.items():
            assert (v2.OUT/name).read_bytes()==body
            assert index['artifact_hashes'][name]==sha256(body).hexdigest()
        for name,expected in index['implementation_hashes'].items():
            assert v1.file_hash(name)==expected
        assert (v2.OUT/'diagnostic_freeze.sha256').read_text().strip()==digest(index)
