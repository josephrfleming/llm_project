"""Seal aggregate artifacts after validation, documentation and offline tests.

Run after phase11c_validate.py and phase11c_reference_audit.py. Never stage data/.
The manifest excludes its own digest and obtains commit identity externally.
"""
import json
import subprocess
from pathlib import Path
from phase11c_validate import ROOT,OUT,OLD,INPUT,BASE,git,custody,sha,write


def main():
    manifest=json.loads((OUT/'integrity_manifest.json').read_text())
    assert custody()==manifest['source_custody']
    assert dict(line.split()[::-1] for line in git('show-ref','--tags').splitlines())==manifest['tag_targets']
    for path,h in manifest['historical_files_sha256'].items(): assert sha(ROOT/path)==h
    original=git('ls-tree','-r','--name-only',BASE).splitlines()
    assert not git('diff',BASE,'--name-only','--',*original)
    current=[p for base in (OUT,ROOT/'src/evidence_first_soc/zeek_native') for p in base.rglob('*') if p.is_file() and '__pycache__' not in str(p)]
    current+=list((ROOT/'scripts').glob('phase11c_*.py'))+[ROOT/'tests/unit/test_zeek_native.py']
    # Scan exact sensitive source values locally without echoing them.
    keys={'id.orig_h','id.resp_h','query','host','uri','server_name','certificate.subject','certificate.issuer','certificate.serial','san.dns'}
    values=set()
    for path in INPUT.glob('*.log'):
        with path.open() as f:
            for line in f:
                obj=json.loads(line)
                for k in keys & obj.keys():
                    v=obj[k]; seq=v if isinstance(v,list) else [v]
                    values.update(x for x in seq if isinstance(x,str) and len(x)>=5)
    for path in current:
        content=path.read_text()
        assert not any(v in content for v in values), 'sensitive source value found; inspect locally'
    full=ROOT/'data/phase11c_tests.log'; native=ROOT/'data/phase11c_native_tests.log'
    assert '382 passed' in full.read_text() and '29 passed' in native.read_text()
    assert not git('ls-files','data')
    assert subprocess.run(['git','check-ignore','-q','data/lab_replay_work/phase11c_v1'],cwd=ROOT).returncode==0
    package=Path('/var/lib/pacman/local/zeek-8.0.6-1/desc')
    assert '\n8.0.6-1\n' in package.read_text()
    manifest.update(installed_zeek_package='8.0.6-1',installed_package_metadata_sha256=sha(package),
        tests=dict(status='PASS',preexisting_tests=355,successor_contract_tests=29,distinct_tests_passed=384,
            full_suite='382 passed, 263 dependency warnings; before two final tests',
            final_successor_module='29 passed, 5 dependency warnings',
            full_suite_log_sha256=sha(full),final_successor_log_sha256=sha(native)),
        privacy=dict(tracked_raw_telemetry=False,private_derivatives_ignored=True,
            exact_sensitive_value_scan='PASS; source endpoint/name/URI/certificate identifier strings >=5 chars scanned locally',
            limitation='Exact string scan plus manual review; not a proof against all possible encodings'),
        all_baseline_tracked_files_unchanged=True,
        seal_command='PYTHONDONTWRITEBYTECODE=1 .venv/bin/python scripts/phase11c_seal.py',
        artifact_sha256={str(p.relative_to(ROOT)):sha(p) for p in sorted(current) if p.name!='integrity_manifest.json'},
        commit_binding='Use git rev-parse HEAD after the single local implementation/results commit; no recursive self-hash')
    write(OUT/'integrity_manifest.json',manifest)
    print(json.dumps(dict(status='PASS',baseline_files_unchanged=True,source_hashes_unchanged=True,
        tags_unchanged=True,privacy_scan='PASS',distinct_tests_passed=384,artifacts_hashed=len(manifest['artifact_sha256']))))


if __name__=='__main__': main()
