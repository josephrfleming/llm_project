"""Verify V4 custody with an independently supplied commit and manifest hash.

The caller must obtain both pins from the reviewed preflight report / new live
 authorization, never by resolving the tag being checked. This module has no
 provider adapter and confers no live authorization.
"""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

START = 'c78cb5b2988c21d0f91c8ed17b80f492fe1986e3'
V3_SHA256 = '2cff0b958bb345570bcc5e201f30d1a7af3b31573ddc61bad5e44a6ec68adf08'
V3 = Path('experiments/phase4b/tokenizer_preflight_v3')
OUT = Path('experiments/phase4b/custody_preflight_v4')
ANCHOR = 'evidence-first-soc-phase4b-preflight-v4'
TEST_AMENDMENT = 'tests/unit/test_tokenizer_preflight_v3.py'


def git(root, *args):
    return subprocess.check_output(['git', '-C', str(root), *args]).decode().strip()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def tag_snapshot(root=Path('.')):
    result = {}
    for name in git(root, 'tag', '--list').splitlines():
        ref = 'refs/tags/' + name
        result[name] = dict(object_id=git(root, 'rev-parse', ref),
                           object_type=git(root, 'cat-file', '-t', ref),
                           commit=git(root, 'rev-parse', ref+'^{commit}'))
    return result


def verify_tags(baseline, current, expected_commit):
    if ANCHOR in baseline:
        raise ValueError('anchor must be outside baseline snapshot')
    if {k: v for k, v in current.items() if k != ANCHOR} != baseline:
        raise ValueError('baseline historical tags changed')
    anchor = current.get(ANCHOR)
    if anchor is None:
        raise ValueError('V4 anchor absent')
    if anchor['object_type'] != 'tag':
        raise ValueError('V4 anchor must be annotated')
    if anchor['commit'] != expected_commit:
        raise ValueError('V4 anchor wrong commit')


def verify_files(root, hashes):
    for name, expected in hashes.items():
        path = root / name
        if not path.is_file() or sha(path.read_bytes()) != expected:
            raise ValueError('file custody changed: ' + name)


def verify(expected_commit, expected_manifest_sha256, root=Path('.')):
    root = Path(root)
    if not re.fullmatch(r'[0-9a-f]{40}', expected_commit):
        raise ValueError('independent full commit pin required')
    data = (root / OUT / 'manifest.json').read_bytes()
    if sha(data) != expected_manifest_sha256:
        raise ValueError('V4 manifest hash mismatch')
    manifest = json.loads(data)
    if (root / OUT / 'manifest.sha256').read_text().strip() != expected_manifest_sha256:
        raise ValueError('V4 hash sidecar mismatch')
    # Bind every file in the reviewed preflight commit, including this verifier,
    # its tests and the manifest, without embedding that commit in its own bytes.
    if git(root, 'rev-list', '--parents', '-n', '1', expected_commit).split() != [expected_commit, START]:
        raise ValueError('V4 commit must have the required baseline as sole parent')
    committed = subprocess.check_output(['git', '-C', str(root), 'show', expected_commit+':'+str(OUT/'manifest.json')])
    if committed != data:
        raise ValueError('manifest not bound to expected V4 commit')
    for name in git(root, 'ls-tree', '-r', '--name-only', expected_commit).splitlines():
        original = subprocess.check_output(['git', '-C', str(root), 'show', expected_commit+':'+name])
        if not (root/name).is_file() or (root/name).read_bytes() != original:
            raise ValueError('preflight commit file changed: '+name)
    verify_tags(manifest['BASELINE_TAG_SNAPSHOT'], tag_snapshot(root), expected_commit)
    verify_files(root, manifest['historical_file_sha256'])
    if sha((root/V3/'manifest.json').read_bytes()) != V3_SHA256:
        raise ValueError('V3 manifest changed')
    if manifest['scientific_manifest_v3'] != json.loads((root/V3/'manifest.json').read_bytes()):
        raise ValueError('scientific design changed')
    for key in ('SCIENTIFIC_DESIGN_CHANGED', 'REQUEST_CONTENT_CHANGED', 'EVALUATION_CASES_CHANGED', 'AUTHORIZED'):
        if manifest[key] != 'NO':
            raise ValueError('invalid governance declaration: '+key)
    if manifest['PROVIDER_CALLS_BEFORE_V4'] != 0 or manifest['PHASE_4B_LIVE_AUTHORIZATION'] != 'NOT_YET_GRANTED':
        raise ValueError('V4 cannot authorize transmission')
    return dict(BASELINE_TAG_SNAPSHOT='PASS', CURRENT_PREFLIGHT_ANCHOR='PASS',
                historical_files_verified=len(manifest['historical_file_sha256']),
                PROVIDER_CALLS=0, AUTHORIZED='NO')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--expected-commit', required=True)
    parser.add_argument('--manifest-sha256', required=True)
    args = parser.parse_args()
    print(json.dumps(verify(args.expected_commit, args.manifest_sha256), sort_keys=True))
