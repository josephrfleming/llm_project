"""V5 delivery-only amendment, metadata diagnosis, and independent custody pins."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from evidence_first_soc.output_repair_v5 import preflight as v5


@pytest.fixture(autouse=True)
def no_network_or_credential(monkeypatch):
    import socket
    def forbidden(*args, **kwargs):
        raise AssertionError('V5 authorizes zero network/provider calls')
    monkeypatch.setattr(socket.socket, 'connect', forbidden)
    monkeypatch.setattr(socket, 'create_connection', forbidden)
    monkeypatch.delenv('MISTRAL_API_KEY', raising=False)


def test_metadata_projection_excludes_response_content():
    envelope = dict(model='ministral-8b-2512', usage=dict(prompt_tokens=9372,
        completion_tokens=2000, total_tokens=11372), choices=[dict(finish_reason='length',
        message=dict(content='Synthetic placeholder A; not a historical response'))])
    before = v5.metadata_projection(v5.canonical(envelope))
    envelope['choices'][0]['message'] = {'content': {'arbitrary': ['Synthetic placeholder B']}}
    assert v5.metadata_projection(v5.canonical(envelope)) == before
    assert set(before) == {'model', 'finish_reason', 'prompt_tokens', 'completion_tokens', 'total_tokens'}


@pytest.mark.parametrize('finish,tokens,configured,state,expected', [
    ('length', 2000, 2000, 'TRUNCATED', True),
    ('stop', 2000, 2000, 'TRUNCATED', False),
    ('model_length', 2000, 2000, 'TRUNCATED', False),
    ('length', 1999, 2000, 'TRUNCATED', False),
    ('length', 2000, 8000, 'TRUNCATED', False),
    ('length', 2000, 2000, 'VALID', False),
])
def test_ceiling_attribution_requires_all_metadata(finish, tokens, configured, state, expected):
    assert v5.ceiling_hit(dict(finish_reason=finish, completion_tokens=tokens), configured, state) is expected


def test_unjustified_repair_fails_closed(monkeypatch):
    original = v5.metadata_projection
    def wrong_finish(data):
        result = original(data)
        result['finish_reason'] = 'stop'
        return result
    monkeypatch.setattr(v5, 'metadata_projection', wrong_finish)
    with pytest.raises(ValueError, match='OUTPUT_BUDGET_REPAIR_JUSTIFIED = NO'):
        v5.diagnose(v5.read(v5.v4.V3 / 'manifest.json'))


def test_uniform_delivery_change_and_deterministic_rebuild():
    artifacts, manifest = v5.generate()
    assert manifest['manifest_version'] == 'PHASE_4B_OUTPUT_REPAIR_MANIFEST_V5'
    assert manifest['AUTHORIZED'] == 'NO' and manifest['EXPERIMENTAL_PROVIDER_CALLS'] == 0
    assert manifest['attempt_ceiling'] == 6 and len(manifest['attempts']) == 6
    old = v5.read(v5.v4.V3 / 'manifest.json')
    for a, prior in zip(manifest['attempts'], old['attempts']):
        before = v5.read(v5.v4.V3 / prior['request_path'])
        after = json.loads(artifacts[a['request_path']])
        assert {k for k in before.keys() | after.keys() if before.get(k) != after.get(k)} == {'max_tokens'}
        assert before['max_tokens'] == 2000 and after['max_tokens'] == 8000
        assert after['messages'] == before['messages']
        assert after['response_format'] == before['response_format']
        assert a['request_sha256'] == v5.v4.sha(artifacts[a['request_path']])
        assert a['baseline_sha256'] == prior['baseline_sha256']
        assert a['compacted_packet_sha256'] == prior['compacted_packet_sha256']
        assert a['token_ids_sha256'] == prior['token_ids_sha256']
        assert a['prompt_plus_schema_allowance_tokens'] <= 12000
        assert a['prompt_plus_schema_allowance_plus_max_output_tokens'] <= 256000
    assert max(a['prompt_plus_schema_allowance_plus_max_output_tokens'] for a in manifest['attempts']) == 19351
    cost = manifest['cost_preflight']
    assert cost['maximum_calculated_provider_spend_usd'] == '0.01163235'
    assert cost['schema_allowance_reserved_maximum_usd'] == '0.01341345'
    assert cost['hard_input_output_ceiling_reservation_six_attempts_usd'] == '0.018'
    for name, data in artifacts.items():
        assert (v5.OUT / name).read_bytes() == data
    assert v5.verify_rebuild() == manifest
    assert v5.output_expansion_decision(1) == 'NO_AUTOMATIC_EXPANSION_AUTHORIZED'
    assert v5.output_expansion_decision(2) == 'STOP_OUTPUT_EXPANSION'
    assert v5.output_expansion_decision(6) == 'STOP_OUTPUT_EXPANSION'
    assert not v5.FUTURE_PATH.exists()


@pytest.mark.parametrize('field,value', [('model','ministral-8b-latest'), ('max_tokens',8000),
                                       ('temperature',0.5), ('tools',[{'type':'function'}])])
def test_changed_predecessor_configuration_rejected(field, value):
    source = next((v5.v4.V3 / 'requests').glob('*.json'))
    request = v5.read(source)
    request[field] = value
    with pytest.raises(ValueError):
        v5.change_output_only(v5.canonical(request))


@pytest.mark.parametrize('mutation', ['valid','wrong_hash','wrong_commit','request','sidecar','extra_tag'])
def test_independent_commit_custody(tmp_path, monkeypatch, mutation):
    monkeypatch.chdir(tmp_path)
    def git(*args):
        return v5.v4.git('.', *args)
    git('init','-q')
    git('config','user.name','V5 custody test')
    git('config','user.email','custody@example.invalid')
    Path('historical').write_text('unchanged')
    git('add','historical'); git('commit','-qm','baseline')
    baseline = git('rev-parse','HEAD')
    monkeypatch.setattr(v5, 'START', baseline)
    out = Path('v5'); out.mkdir()
    monkeypatch.setattr(v5, 'OUT', out)
    manifest = {'BASELINE_TAG_SNAPSHOT':v5.v4.tag_snapshot()}
    data = v5.canonical(manifest)
    (out/'manifest.json').write_bytes(data)
    (out/'manifest.sha256').write_text(v5.v4.sha(data)+'\n')
    (out/'request.json').write_text('{"max_tokens":8000}')
    git('add','.'); git('commit','-qm','preflight')
    commit = git('rev-parse','HEAD')
    # Isolate commit custody in this disposable repository. Full real-artifact
    # regeneration is independently exercised by the integration test above.
    monkeypatch.setattr(v5, 'verify_rebuild', lambda: deepcopy(manifest))
    expected_hash = v5.v4.sha(data)
    if mutation == 'wrong_hash': expected_hash = '0'*64
    if mutation == 'wrong_commit': commit = baseline
    if mutation == 'request': (out/'request.json').write_text('{"max_tokens":16000}')
    if mutation == 'sidecar': (out/'manifest.sha256').write_text('0'*64)
    if mutation == 'extra_tag': git('tag','unexpected')
    if mutation == 'valid':
        assert v5.verify_commit(commit, expected_hash)['V5_COMMIT_BINDING'] == 'PASS'
    else:
        with pytest.raises(ValueError):
            v5.verify_commit(commit, expected_hash)
