"""Final local custody/privacy/test sealing. Excludes manifest self-hash."""
import ast
import json
import re
import subprocess
from pathlib import Path
from phase11d_validate import ROOT,OUT,BASE,BRANCH,custody,git,sha,write,INPUT


def main():
    m=json.loads((OUT/'integrity_manifest.json').read_text())
    assert custody()==m['source_custody']
    assert git('branch','--show-current')==BRANCH
    assert git('merge-base',BASE,'HEAD')==BASE
    baseline=git('ls-tree','-r','--name-only',BASE).splitlines()
    assert not git('diff','--name-only',BASE,'--',*baseline)
    assert dict(line.split()[::-1] for line in git('show-ref','--tags').splitlines())==m['tag_targets']
    for path,h in m['historical_files_sha256'].items():assert sha(ROOT/path)==h
    required='README.md rule_applicability_contract.json historical_sigma_reclassification.json routing_impact.json connection_view_contract.md connection_view_results.json consumer_relation_audit.json case_membership_safety.json next_evidence_results.json claim_consumer_results.json progressive_disclosure_results.json context_retrieval_comparison.json performance_results.json whole_history_capacity_design.md architecture_decision.md integrity_manifest.json'.split()
    assert all((OUT/p).is_file() for p in required)
    files=[p for d in (OUT,ROOT/'src/evidence_first_soc/source_aware') for p in d.rglob('*') if p.is_file() and '__pycache__' not in str(p)]
    files+=list((ROOT/'scripts').glob('phase11d_*.py'))+[ROOT/'tests/unit/test_source_aware.py']
    for p in files:
        if p.suffix=='.py':ast.parse(p.read_text())
        if p.suffix=='.json':json.loads(p.read_text())
    sensitive=set();keys={'id.orig_h','id.resp_h','query','host','uri','server_name','certificate.subject','certificate.issuer','certificate.serial','san.dns'}
    for p in INPUT.glob('*.log'):
        with p.open() as f:
            for line in f:
                row=json.loads(line)
                for k in row.keys() & keys:
                    value=row[k];values=value if isinstance(value,list) else [value]
                    sensitive.update(v for v in values if isinstance(v,str) and len(v)>=5)
    for p in files:
        text=p.read_text()
        assert not any(v in text for v in sensitive),'sensitive source value detected; inspect locally without echoing values'
        assert not re.search(r'(?:sk-[A-Za-z0-9]{20,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)',text),'secret pattern detected'
    assert not git('ls-files','data')
    assert subprocess.run(['git','check-ignore','-q','data/lab_replay_work/phase11d_v2'],cwd=ROOT).returncode==0
    log=ROOT/'data/phase11d_tests_final.log';text=log.read_text()
    assert '411 passed, 303 warnings' in text and 'failed' not in text
    validation=ROOT/'data/phase11d_validation_final.log'
    assert json.loads(validation.read_text().splitlines()[-1])['status']=='PASS'
    m.update(baseline_tree=git('rev-parse',BASE+'^{tree}'),baseline_tracked_files_verified=len(baseline),
        baseline_tracked_files_unchanged=True,
        tests=dict(status='PASS',total=411,preexisting=384,phase11d=27,warnings=303,seconds=53.68,
            log_sha256=sha(log),command='PYTHONDONTWRITEBYTECODE=1 .venv/bin/pytest -q'),
        validation=dict(status='PASS',log_sha256=sha(validation),private_work='data/lab_replay_work/phase11d_v2',
            source_indexes_opened_read_only=True),
        privacy=dict(raw_telemetry_tracked=False,private_derivatives_ignored=True,exact_sensitive_field_scan='PASS',secret_pattern_scan='PASS',
            scan_limit='exact known endpoint/name/URI/certificate strings >=5 chars, secret patterns and manual review; not a proof against every encoding'),
        artifact_sha256={str(p.relative_to(ROOT)):sha(p) for p in sorted(files) if p.name!='integrity_manifest.json'},
        seal_command='PYTHONDONTWRITEBYTECODE=1 .venv/bin/python scripts/phase11d_seal.py',
        commit_binding='Obtain new HEAD externally after the single implementation/results commit; no recursive self-hash')
    write(OUT/'integrity_manifest.json',m)
    print(json.dumps(dict(status='PASS',baseline_unchanged=True,historical_tags_unchanged=True,source_hashes_unchanged=True,
        tests_passed=411,artifacts_hashed=len(m['artifact_sha256']),privacy_scan='PASS')))


if __name__=='__main__':main()
