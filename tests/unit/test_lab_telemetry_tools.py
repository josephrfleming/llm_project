"""Offline safety tests; artificial bytes stay in pytest temp directories."""
import importlib.util
import json
from pathlib import Path
import sys
import pytest

SPEC = importlib.util.spec_from_file_location('lab_tools', Path(__file__).resolve().parents[2] / 'scripts/lab_telemetry_tools.py')
tools = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tools)

@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setattr(tools, 'ROOT', tmp_path)
    (tmp_path / 'data').mkdir()
    return tmp_path

def invoke(monkeypatch, *args):
    monkeypatch.setattr(sys, 'argv', ['lab_tools', *map(str, args)])
    return tools.main()

def test_unsafe_output_and_symlink(lab):
    for path in ['/', '/etc', lab, lab/'data', lab/'data/../outside']:
        with pytest.raises(ValueError):
            tools.safe(path)
    (lab/'data/link').symlink_to(lab, target_is_directory=True)
    with pytest.raises(ValueError):
        tools.safe(lab/'data/link/output')

@pytest.mark.parametrize('family', ['suricata', 'snort'])
def test_copy_exact_and_no_overwrite(lab, monkeypatch, family):
    source = lab/'saved.log'
    raw = b'{"event_type":"flow"}\nmalformed\x00\n\n'
    source.write_bytes(raw)
    args = ('import-file', '--source', source, '--family', family, '--name', 'eve.json')
    assert invoke(monkeypatch, *args) == 0
    dest = lab/'data/lab_replay_input'/family/'eve.json'
    assert dest.read_bytes() == source.read_bytes() == raw
    assert dest.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        invoke(monkeypatch, *args)

def test_source_symlink_refused(lab, monkeypatch):
    (lab/'target').write_text('{}\n')
    (lab/'link').symlink_to(lab/'target')
    with pytest.raises(ValueError):
        invoke(monkeypatch, 'import-file', '--source', lab/'link', '--family', 'zeek', '--name', 'conn.log')

def test_scanner_does_not_disclose_or_mutate(lab):
    p = lab/'private'
    raw = b'{"Authorization":"Bearer TEST_ONLY_MARKER", "password":"TEST_ONLY_MARKER", "api_key":"TEST_ONLY_MARKER", "cookie":"TEST_ONLY_MARKER"}\n'
    p.write_bytes(raw)
    findings = tools.scan([p])
    assert len(findings) == 5
    assert 'TEST_ONLY_MARKER' not in json.dumps(findings)
    assert str(p) not in json.dumps(findings)
    assert p.read_bytes() == raw
    assert all(set(f) == {'file','record_locator','category','fingerprint'} for f in findings)

def test_manifest_identity_and_empty_gate(lab, monkeypatch):
    input_dir = lab/'data/lab_replay_input'
    (input_dir/'zeek').mkdir(parents=True)
    meta = {'sensor_versions':{}, 'collection_start':None,'collection_end':None,'interface':None,'acquisition_notes':'test only','activity_journal_path':None,'REAL_LAB_DATA':'UNLABELED_BACKGROUND','command_config_metadata':[]}
    metadata = lab/'data/meta.json'
    metadata.write_text(json.dumps(meta))
    out = lab/'data/manifest.json'
    args = ('manifest','--input',input_dir,'--metadata',metadata,'--output',out)
    with pytest.raises(ValueError):
        invoke(monkeypatch,*args)
    assert not out.exists()
    (input_dir/'zeek/conn.log').write_bytes(b'{}\n')
    assert invoke(monkeypatch,*args) == 0
    result=json.loads(out.read_text())
    canonical=json.dumps(result['files'],sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
    assert result['dataset_id'] == tools.sha(canonical)
    assert result['files'][0]['sha256'] == tools.sha(b'{}\n')
    with pytest.raises(FileExistsError):
        invoke(monkeypatch,*args)

def test_special_file_refused(lab):
    import os
    p=lab/'fifo'
    os.mkfifo(p)
    with pytest.raises(ValueError):
        tools.read_regular(p)
