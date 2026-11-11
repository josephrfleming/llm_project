"""Official model-token accounting and custody, with network forbidden."""
import json
from copy import deepcopy
from pathlib import Path

import pytest
from pydantic import ValidationError
from mistral_common.protocol.instruct.request import ChatCompletionRequest
from evidence_first_soc.model_eval.packet import canonical, digest
from evidence_first_soc.tokenizer_preflight_v3 import preflight as v3


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    import socket
    def forbidden(*args, **kwargs):
        raise AssertionError('No provider or network calls authorized')
    monkeypatch.setattr(socket.socket, 'connect', forbidden)
    monkeypatch.setattr(socket, 'create_connection', forbidden)
    monkeypatch.delenv('MISTRAL_API_KEY', raising=False)


@pytest.fixture(autouse=True)
def replay_historical_v3_tags(monkeypatch):
    """Scientific V3 rebuilds run against their explicitly frozen tag view.

    This is test-only historical replay. Runtime V3 remains unchanged and its
    failure against actual tags is covered by the V4 custody regression suite.
    """
    original = v3.v1.git
    frozen = json.loads((v3.OUT/'custody/preservation.json').read_bytes())['historical_tags']
    def historical_git(*args):
        if args == ('show-ref', '--tags'):
            return frozen
        return original(*args)
    monkeypatch.setattr(v3.v1, 'git', historical_git)


@pytest.fixture(scope='module')
def counter():
    return v3.OfficialCounter()


@pytest.fixture
def generated():
    return v3.generate()


def test_pinned_loading_and_artifact_hash(counter, tmp_path, monkeypatch):
    assert v3.v1.file_hash(v3.OUT/'custody/tekken.json') == v3.TOKENIZER_SHA256
    bad = tmp_path/'tekken.json'
    bad.write_text('{}')
    with pytest.raises(ValueError, match='artifact hash'):
        v3.OfficialCounter(bad)
    monkeypatch.setattr(v3, 'version', lambda _: '0.0.0')
    with pytest.raises(ValueError, match='package version'):
        v3.OfficialCounter()


def test_known_small_fixture_and_full_chat(counter):
    messages = [{'role': 'user', 'content': 'Hello!'}]
    # Fixed IDs include BOS, INST and closing INST, not merely text encoding.
    assert counter.encode(messages) == [1, 3, 22177, 1033, 4]
    assert counter.encode(messages) == counter.encode(deepcopy(messages))
    raw = counter.chat.instruct_tokenizer.tokenizer.encode('Hello!', bos=False, eos=False)
    assert raw == [22177, 1033]
    with_system = [{'role': 'system', 'content': 'Return JSON.'}, *messages]
    assert len(counter.encode(with_system)) > len(counter.encode(messages))


def test_schema_unknown_not_silently_dropped(counter):
    body = json.loads(next((v3.v2.OUT/'requests').glob('*.json')).read_bytes())
    # mistral-common does not implement the hosted json_schema option.
    with pytest.raises(ValidationError):
        ChatCompletionRequest(messages=body['messages'], response_format=body['response_format'])
    before = canonical(body)
    result = counter.request(body)
    assert canonical(body) == before
    assert result['schema_unknown_allowance_tokens'] > 128
    assert result['prompt_plus_schema_allowance_tokens'] == result['OFFICIAL_PROMPT_TOKENS'] + result['schema_unknown_allowance_tokens']
    changed = deepcopy(body)
    changed['safe_prompt'] = True
    with pytest.raises(ValueError, match='configuration'):
        counter.request(changed)
    changed = deepcopy(body)
    changed['response_format']['json_schema']['schema'] = {}
    with pytest.raises(ValueError, match='schema changed'):
        counter.request(changed)


def test_exact_12k_boundary():
    assert v3.fits(12000)
    assert not v3.fits(12001)
    for invalid in (True, 12000.0, -1, 0, '12000'):
        assert not v3.fits(invalid)


def test_six_counts_request_bytes_and_no_content_mutation(generated, counter):
    artifacts, summary = generated
    expected = {'clear_sequence': 9372, 'weakening': 6057, 'competing': 5484,
                'request_only': 3466, 'clock_ambiguity': 2814, 'missing_link': 2356}
    assert len(summary['cases']) == 6
    counts = [r['OFFICIAL_PROMPT_TOKENS'] for r in summary['cases']]
    assert counts == sorted(expected.values(), reverse=True)
    for row in summary['cases']:
        key = row['case_key']
        assert row['OFFICIAL_PROMPT_TOKENS'] == expected[key.removeprefix('evaluation_capability_')]
        data = artifacts[row['request_path']]
        assert data == (v3.v2.OUT/row['request_path']).read_bytes()
        body = json.loads(data)
        assert row['request_sha256'] == digest(body)
        assert row['SERIALIZED_HTTP_OR_REQUEST_BODY_BYTES'] == len(data)
        assert row['CONFIGURED_OUTPUT_TOKEN_CEILING'] == 2000
        assert row['OFFICIAL_PROMPT_TOKENS'] == counter.request(body)['OFFICIAL_PROMPT_TOKENS']
        assert row['OFFICIAL_STRUCTURED_TO_RAW_TOKEN_RATIO'] == row['OFFICIAL_PROMPT_TOKENS']/row['official_raw_prompt_tokens']
        compacted = json.loads(body['messages'][1]['content'])['case_packet']
        assert canonical(compacted) == Path(row['compacted_packet_path']).read_bytes()
        assert digest(compacted) == row['compacted_packet_sha256']
    assert summary['SCHEMA_TOKEN_ACCOUNTING'] == 'UNKNOWN'
    assert summary['complete_hosted_prompt_count_certified'] is False
    assert summary['OFFICIAL_STRUCTURED_OVER_12000'] == 0
    assert summary['PHASE_4B_V3_INPUT_GATE'] == 'PASS'
    assert summary['SCHEMA_ALLOWANCE_OVER_12000'] == 0


def test_lossless_all_sixty_and_historical_preservation(generated):
    _, summary = generated
    p = summary['task_fact_preservation']
    assert p['packets_verified'] == 60
    assert all(v is True for k, v in p.items() if k not in ('packets_verified', 'v1_manifest_sha256', 'v2_diagnostic_sha256'))
    assert p['v1_manifest_sha256'] == v3.v2.V1_HASH
    assert not (v3.v2.OUT/'manifest.json').exists()
    assert not Path('experiments/phase4b/live').exists()


def test_manifest_reproducible_and_unauthorized(generated):
    artifacts, summary = generated
    rebuilt, second = v3.generate()
    assert artifacts == rebuilt and summary == second
    for name, data in artifacts.items():
        assert (v3.OUT/name).read_bytes() == data
    manifest = json.loads(artifacts['manifest.json'])
    assert artifacts['manifest.sha256'] == (digest(manifest)+'\n').encode()
    assert manifest['attempt_ceiling'] == len(manifest['attempts']) == 6
    assert manifest['dollar_ceiling_usd'] == '1.00'
    assert manifest['retries'] == manifest['replacements'] == manifest['raw_live_attempts'] == 0
    assert manifest['EXPERIMENTAL_PROVIDER_CALLS'] == 0
    assert manifest['PHASE_4B_LIVE_AUTHORIZATION'] == 'NOT_YET_GRANTED'
    assert manifest['AUTHORIZED'] == 'NO'
    assert summary['exact_official_count_reserved_maximum_usd'] == '0.00623235'


def test_fail_gate_produces_no_manifest(monkeypatch):
    original = v3.OfficialCounter.request
    def oversized(self, body):
        result = original(self, body)
        result.update(OFFICIAL_PROMPT_TOKENS=12001, MODEL_VISIBLE_PROMPT_TOKENS=12001,
                      prompt_plus_schema_allowance_tokens=13000, official_structured_fits_12000='NO')
        return result
    monkeypatch.setattr(v3.OfficialCounter, 'request', oversized)
    artifacts, summary = v3.generate()
    assert summary['PHASE_4B_V3_INPUT_GATE'] == 'FAIL'
    assert summary['OFFICIAL_STRUCTURED_OVER_12000'] == 6
    assert 'manifest.json' not in artifacts
