"""Build/inventory regressions; no helper native boundary is constructed."""
import json
from pathlib import Path
import sys
import stat
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
from efs_helper_package_v1 import build as builder
from efs_helper_package_v1 import integrity as i


@pytest.fixture(scope='module')
def built(tmp_path_factory):
    parent = tmp_path_factory.mktemp('package-build')
    value = builder.build(ROOT, parent / 'first')
    return parent, value


def test_complete_reproducible_package(built):
    parent, first = built
    second = builder.build(ROOT, parent / 'second')
    assert first['manifest_sha256'] == second['manifest_sha256']
    manifest = i.verify(first['payload'], first['manifest'], first['manifest_sha256'])
    files = {x['destination'] for x in manifest['files'] if x['type'] == 'regular'}
    lock = json.loads((builder.PACKAGE / 'inputs.json').read_bytes())
    assert len(lock['application']) == 47
    assert len(lock['generated_schemas']['files']) == 4
    assert len(lock['dependencies']) == 21
    assert 'lab_tcp_helper.py' in files
    assert 'python/evidence_first_soc/policy/lab_tcp_helper.py' in files
    assert 'python/evidence_first_soc/cli/__init__.py' not in files
    assert all(not {'tests', 'build', '__pycache__', '.venv', 'experiments'}.intersection(Path(p).parts) for p in files)
    assert not any(p.endswith(('.pyc', '.pth')) for p in files)


@pytest.mark.parametrize('kind', ['missing', 'hash', 'unlisted', 'symlink', 'directory-symlink', 'executable', 'writable-root'])
def test_inventory_rejects_tampering(tmp_path, kind):
    root = tmp_path / 'payload';root.mkdir()
    (root/'a.py').write_bytes(b'pass\n');(root/'sub').mkdir()
    records = [dict(destination=p, owner='root', group='root', basis={}, **v) for p,v in i.inventory(root).items()]
    manifest = tmp_path/'manifest.json';manifest.write_bytes(i.encoded(dict(schema_version='efs-helper-package-manifest/1',files=records)))
    pin=i.sha(manifest.read_bytes())
    if kind=='missing':(root/'a.py').unlink()
    if kind=='hash':(root/'a.py').write_bytes(b'changed')
    if kind=='unlisted':(root/'unlisted.py').write_bytes(b'pass')
    if kind=='symlink':(root/'a.py').unlink();(root/'a.py').symlink_to(manifest)
    if kind=='directory-symlink':(root/'sub').rmdir();(root/'sub').symlink_to(tmp_path,target_is_directory=True)
    if kind=='executable':(root/'a.py').chmod(0o755)
    if kind=='writable-root':root.chmod(0o777)
    with pytest.raises((ValueError,OSError)):i.verify(root,manifest,pin)


@pytest.mark.parametrize('path', ['../a','/a','a/../b','a//b','./a','a/','a\\b',''])
def test_path_escape(path):
    with pytest.raises(ValueError):i.name(path)


def test_duplicate_destinations(tmp_path):
    root=tmp_path/'p';root.mkdir();(root/'a').write_bytes(b'a')
    record=dict(destination='a',owner='root',group='root',basis={},**i.inventory(root)['a'])
    manifest=tmp_path/'m';manifest.write_bytes(i.encoded(dict(schema_version='efs-helper-package-manifest/1',files=[record,record])))
    with pytest.raises(ValueError,match='duplicate'):i.verify(root,manifest,i.sha(manifest.read_bytes()))


def test_detached_manifest_pin(built,tmp_path):
    _,v=built
    with pytest.raises(ValueError,match='identity'):i.verify(v['payload'],v['manifest'],'0'*64)


def test_missing_source_before_output(tmp_path):
    source=tmp_path/'source';source.mkdir();dest=tmp_path/'not-created'
    with pytest.raises(OSError):builder.build(source,dest)
    assert not dest.exists()


def test_dependency_mismatch_before_output(tmp_path,monkeypatch):
    class Mismatch:
        version='0.0.0'
    monkeypatch.setattr(builder.importlib.metadata,'distribution',lambda name:Mismatch())
    with pytest.raises(ValueError,match='dependency'):builder.build(ROOT,tmp_path/'not-created')
    assert not (tmp_path/'not-created').exists()


def test_interpreter_mismatch_before_output(tmp_path,monkeypatch):
    monkeypatch.setattr(builder.platform,'machine',lambda:'not-qualified-architecture')
    with pytest.raises(ValueError,match='ABI'):builder.build(ROOT,tmp_path/'not-created')
    assert not (tmp_path/'not-created').exists()


def test_existing_destination_untouched(tmp_path):
    (tmp_path/'existing').mkdir();(tmp_path/'existing'/'work').write_bytes(b'preserve')
    with pytest.raises(ValueError,match='new output'):builder.build(ROOT,tmp_path/'existing')
    assert (tmp_path/'existing'/'work').read_bytes()==b'preserve'


def test_protected_owner_and_writable_ancestor_rejected(tmp_path):
    (tmp_path/'code').mkdir()
    with pytest.raises(ValueError,match='ancestor'):i.protected_tree(tmp_path/'code')


@pytest.mark.parametrize('fault',[None,'owner','writable','symlink'])
def test_proposed_root_layout_with_stat_only_test_model(tmp_path,monkeypatch,fault):
    root=tmp_path/'protected';root.mkdir();code=root/'entry.py';code.write_bytes(b'pass\n')
    actual=Path.lstat
    def proposed(path):
        s=actual(path)
        # TEST-ONLY model of future root-owned, protected ancestors; no chown.
        mode=s.st_mode & ~0o022;uid=0
        if path==code:
            if fault=='owner':uid=1000
            if fault=='writable':mode|=0o020
            if fault=='symlink':mode=stat.S_IFLNK|0o777
        return SimpleNamespace(st_mode=mode,st_uid=uid)
    monkeypatch.setattr(Path,'lstat',proposed)
    if fault:
        with pytest.raises(ValueError):i.protected_tree(root)
    else:i.protected_tree(root)


def test_actual_staged_file_tamper(built):
    _,v=built;file=Path(v['payload'])/'python/evidence_first_soc/policy/lab_tcp_helper.py';old=file.read_bytes()
    try:
        file.write_bytes(old+b'\n')
        with pytest.raises(ValueError):i.verify(v['payload'],v['manifest'],v['manifest_sha256'])
    finally:file.write_bytes(old)
    i.verify(v['payload'],v['manifest'],v['manifest_sha256'])
