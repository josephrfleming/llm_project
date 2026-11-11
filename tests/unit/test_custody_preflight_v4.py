"""Custody tamper regressions; all tag mutations use disposable repositories."""
import json
import subprocess
from pathlib import Path

import pytest
from evidence_first_soc.custody_preflight_v4 import verify as v4
from evidence_first_soc.tokenizer_preflight_v3 import preflight as v3


def test_original_failure_reproduced():
    with pytest.raises(ValueError, match='historical file/tag custody changed'):
        v3.preservation()


def test_frozen_science_and_audit():
    m = json.loads((v4.OUT/'manifest.json').read_bytes())
    v4.verify_files(Path('.'), m['historical_file_sha256'])
    assert v4.sha((v4.V3/'manifest.json').read_bytes()) == v4.V3_SHA256
    assert m['scientific_manifest_v3'] == json.loads((v4.V3/'manifest.json').read_bytes())
    current = v4.tag_snapshot()
    current.pop(v4.ANCHOR, None)
    assert current == m['BASELINE_TAG_SNAPSHOT']
    assert m['SCIENTIFIC_DESIGN_CHANGED'] == m['REQUEST_CONTENT_CHANGED'] == m['EVALUATION_CASES_CHANGED'] == 'NO'
    assert m['PROVIDER_CALLS_BEFORE_V4'] == 0
    assert m['AUTHORIZED'] == 'NO'


@pytest.fixture
def repo(tmp_path):
    def g(*args):
        return v4.git(tmp_path, *args)
    g('init', '-q')
    g('config', 'user.name', 'Custody test')
    g('config', 'user.email', 'custody@example.invalid')
    (tmp_path/'artifact').write_text('original')
    g('add', 'artifact')
    g('commit', '-qm', 'baseline')
    g('tag', '-a', 'historical', '-m', 'historical')
    baseline = v4.tag_snapshot(tmp_path)
    g('commit', '--allow-empty', '-qm', 'preflight')
    commit = g('rev-parse', 'HEAD')
    g('tag', '-a', v4.ANCHOR, '-m', 'anchor', commit)
    return tmp_path, g, baseline, commit


@pytest.mark.parametrize('mutation', ['valid', 'moved', 'missing', 'reannotated', 'unexpected', 'absent', 'wrong', 'lightweight'])
def test_tag_custody(repo, mutation):
    path, g, baseline, commit = repo
    if mutation == 'moved':
        g('tag', '-f', 'historical', commit)
    elif mutation == 'missing':
        g('tag', '-d', 'historical')
    elif mutation == 'reannotated':
        g('tag', '-f', '-a', 'historical', '-m', 'changed annotation', baseline['historical']['commit'])
    elif mutation == 'unexpected':
        g('tag', 'unexpected-historical')
    elif mutation == 'absent':
        g('tag', '-d', v4.ANCHOR)
    elif mutation == 'wrong':
        g('tag', '-f', '-a', v4.ANCHOR, '-m', 'wrong', baseline['historical']['commit'])
    elif mutation == 'lightweight':
        g('tag', '-f', v4.ANCHOR, commit)
    if mutation == 'valid':
        assert v4.ANCHOR not in baseline
        v4.verify_tags(baseline, v4.tag_snapshot(path), commit)
    else:
        with pytest.raises(ValueError):
            v4.verify_tags(baseline, v4.tag_snapshot(path), commit)


@pytest.mark.parametrize('mutation', ['changed', 'missing'])
def test_artifact_tamper(tmp_path, mutation):
    p = tmp_path/'request.json'
    p.write_bytes(b'exact request')
    hashes = {p.name: v4.sha(p.read_bytes())}
    v4.verify_files(tmp_path, hashes)
    if mutation == 'changed':
        p.write_bytes(b'changed request')
    else:
        p.unlink()
    with pytest.raises(ValueError, match='file custody changed'):
        v4.verify_files(tmp_path, hashes)


@pytest.mark.parametrize('mutation', ['valid', 'hash', 'artifact', 'sidecar', 'commit'])
def test_complete_verifier(repo, monkeypatch, mutation):
    path, g, baseline, parent = repo
    monkeypatch.setattr(v4, 'START', parent)
    (path/v4.V3).mkdir(parents=True)
    source = (v4.V3/'manifest.json').read_bytes()
    (path/v4.V3/'manifest.json').write_bytes(source)
    (path/v4.OUT).mkdir(parents=True)
    m = json.loads((v4.OUT/'manifest.json').read_bytes())
    m['BASELINE_TAG_SNAPSHOT'] = baseline
    m['historical_file_sha256'] = {'artifact': v4.sha(b'original')}
    data = json.dumps(m).encode()
    (path/v4.OUT/'manifest.json').write_bytes(data)
    expected_hash = v4.sha(data)
    (path/v4.OUT/'manifest.sha256').write_text(expected_hash+'\n')
    g('add', '.')
    g('commit', '-qm', 'V4 manifest')
    commit = g('rev-parse', 'HEAD')
    g('tag', '-f', '-a', v4.ANCHOR, '-m', 'V4', commit)
    if mutation == 'hash':
        expected_hash = '0'*64
    elif mutation == 'artifact':
        (path/'artifact').write_text('tampered')
    elif mutation == 'sidecar':
        (path/v4.OUT/'manifest.sha256').write_text('0'*64)
    elif mutation == 'commit':
        commit = parent
    if mutation == 'valid':
        assert v4.verify(commit, expected_hash, path)['CURRENT_PREFLIGHT_ANCHOR'] == 'PASS'
    else:
        with pytest.raises(ValueError):
            v4.verify(commit, expected_hash, path)
