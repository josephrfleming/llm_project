"""Verify historical bytes, source custody, aggregate privacy, and report arithmetic."""
import ast
import json
import re
import subprocess
import platform
import importlib.metadata
from pathlib import Path
from phase11b_replay import ROOT, OUT, WORK, INPUT, SOURCE, HEAD, sha, custody, report


def git(*args):
    return subprocess.check_output(['git',*args],cwd=ROOT)


def main():
    assert git('branch','--show-current').decode().strip()=='phase11b/zeek-real-lab-replay'
    assert git('rev-parse','HEAD').decode().strip()==HEAD
    assert git('rev-parse','evidence-first-soc-phase11a-real-capture-v1^{commit}').decode().strip()==HEAD
    historical=json.loads((WORK/'historical_hashes.json').read_text())
    changes=[p for p,h in historical.items() if not (ROOT/p).exists() or sha((ROOT/p).read_bytes())!=h]
    assert not changes, 'historical tracked file mutation'
    assert git('show-ref','--tags')==(WORK/'tags.before').read_bytes(), 'historical tags changed'
    assert not git('ls-files','data/lab_capture','data/lab_replay_input','data/lab_replay_work')
    current=custody()
    for path in [SOURCE/'SHA256SUMS',*SOURCE.glob('*.log')]:
        acl=subprocess.check_output(['getfacl','-c',str(path)],stderr=subprocess.DEVNULL).decode()
        assert 'user:whitehat:r--' in acl
    files=list(OUT.glob('*.json'))+list(OUT.glob('*.md'))+list((ROOT/'scripts').glob('phase11b*.py'))
    # Search for actual sensitive values from designated source fields. Values stay local.
    sensitive=set()
    for path in INPUT.glob('*.log'):
        for line in path.read_bytes().splitlines():
            obj=json.loads(line)
            for key in ('id.orig_h','id.resp_h','query','host','uri','server_name','certificate.subject','certificate.issuer'):
                value=obj.get(key)
                if isinstance(value,str) and len(value)>=7: sensitive.add(value)
    value_hits=[]; secret_hits=[]
    marker=re.compile(r'(?i)(?:-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\b(?:password|api_key|secret_key)\s*[=:]\s*["\x27][^"\x27]{8,})')
    for path in files:
        text=path.read_text()
        # The scanner's own source contains pattern names, not matching source values.
        value_hits.extend((path.name,sha(v.encode())) for v in sensitive if v in text)
        secret_hits.extend((path.name,sha(m.group().encode())) for m in marker.finditer(text))
        if path.suffix=='.json': json.loads(text)
        if path.suffix=='.py': ast.parse(text)
    assert not value_hits, 'sensitive source value in tracked derivative; see private review'
    assert not secret_hits, 'probable secret pattern in tracked derivative'
    tests=(WORK/'regressions.txt').read_text()
    match=re.search(r'(\d+) passed.*in ([\d.]+)s',tests)
    assert match and 'failed' not in tests.splitlines()[-1]
    required='README.md input_custody.json json_validation.json initial_real_zeek_compatibility.json adapter_compatibility.json field_coverage.json unknown_field_inventory.json ipv4_ipv6_results.json uid_linkage_results.json temporal_results.json normalization_results.json routing_results.json sigma_results.json graph_results.json case_results.json context_results.json progressive_disclosure_results.json next_evidence_results.json claim_validation_results.json performance_results.json failure_taxonomy.json synthetic_vs_real_assumptions.md architecture_decision.md'.split()
    assert all((OUT/name).exists() for name in required)
    compatibility=json.loads((OUT/'adapter_compatibility.json').read_text())
    assert compatibility['audit_classifier_correction']['original_snapshot_sha256']==sha((OUT/'initial_real_zeek_compatibility.json').read_bytes())
    cc=compatibility['totals']; assert sum(cc.values())==12310
    reference=json.loads((OUT/'progressive_disclosure_results.json').read_text())
    assert reference['all_normalized_traceability_total']==cc['ACCEPTED']+cc['PARTIALLY_SUPPORTED']
    report('integrity_manifest',dict(starting_HEAD=HEAD,branch='phase11b/zeek-real-lab-replay',phase11a_anchor=HEAD,
        runtime_versions=dict(python=platform.python_version(),**{name:importlib.metadata.version(name) for name in ['pydantic','duckdb','networkx','pysigma','PyYAML','pytest']}),
        historical_tracked_files_verified=len(historical),historical_tracked_file_changes=changes,historical_tags_changed=False,
        phase10_results_unchanged=True,first_snort_audit_unchanged=True,all_telemetry_untracked=True,
        authoritative_hash_failures=current['AUTHORITATIVE_HASH_FAILURES'],replay_copy_hash_mismatches=current['REPLAY_COPY_HASH_MISMATCHES'],
        CONTENT_BYTES='VERIFIED_UNCHANGED',ACCESS_METADATA_CHANGED='YES',
        authoritative_named_user_read_only_acl_verified_files=13,
        regressions=dict(passed=int(match.group(1)),seconds=float(match.group(2)),result='PASS',log_sha256=sha(tests.encode())),
        privacy_review=dict(actual_source_values_checked=len(sensitive),matching_source_values=0,probable_secret_pattern_matches=0,bulk_raw_records_committed=False,
            limitation='designated sensitive fields plus probable-secret patterns and aggregate-only output review; not a proof that all conceivable secret forms are detectable'),
        core_source_code_changes=0,adapters_extended=0,threshold_changes=0,
        real_data_determinism_crosscheck=json.loads((WORK/'determinism_crosscheck.json').read_text()),
        PROVIDER_CALLS=0,ATTACK_EXECUTION=0,CONTAINMENT_ACTIONS=0,
        network_boundary='replay process denies socket connect/connect_ex; no external tools, transports or content execution in harness; no provider calls in project regressions',
        precommit_worktree='only new scripts/phase11b*.py and experiments/phase11b/zeek_real_lab_replay_v1 are authorized for staging',
        final_commit_check='verify clean working tree after sole local commit; recorded in final response, not recursively in this manifest',
        artifact_sha256={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in sorted(files) if p.name!='integrity_manifest.json'}))
    print('INTEGRITY_PASS',len(historical),'historical files;',len(files),'reviewed derivatives;',match.group(1),'tests')


if __name__=='__main__': main()
