"""Phase-9 custody: historical artifacts, golden references, policy and local commit."""
import argparse,json,subprocess
from pathlib import Path
from phase9_common import *
from phase9_baseline import START

def git(*args):return subprocess.check_output(['git',*args]).decode().strip()

def checks():
    assert git('branch','--show-current')=='phase9/claim-validation-optimization'
    assert git('rev-parse','evidence-first-soc-phase8-v1^{}')==START
    frozen=json.loads((OUT/'historical_freeze.json').read_bytes());assert git('show-ref','--tags')==frozen['tags'].strip()
    changed=[p for p,h in frozen['files'].items() if sha(Path(p).read_bytes())!=h]
    assert sorted(changed)==['src/evidence_first_soc/cli/__init__.py','src/evidence_first_soc/history/cli.py'],changed
    phase4=json.loads(Path('experiments/phase4/freeze.json').read_bytes())
    for name,expected in phase4.items():
        target=Path('docs/historical/claim_validation_phase4.md') if name=='docs/claim_validation.md' else Path(name)
        assert sha(target.read_bytes())==expected,name
    assert Path('docs/claim_validation.md').read_bytes().startswith(Path('docs/historical/claim_validation_phase4.md').read_bytes())
    # Reverify existing artifact manifests without pretending the current branch
    # is an old release branch or modifying historical source-hash envelopes.
    history=[]
    for path in sorted(Path('experiments').rglob('integrity_manifest.json')):
        if path.is_relative_to(OUT):continue
        data=json.loads(path.read_bytes());count=0
        for key in ['artifact_sha256','audit_artifact_sha256','derivative_artifact_sha256','files']:
            if not isinstance(data.get(key),dict):continue
            for name,expected in data[key].items():
                if not isinstance(expected,str) or len(expected)!=64:continue
                candidates=[path.parent/name,Path(name)]
                candidate=next((p for p in candidates if p.exists()),None)
                assert candidate is not None,(path,name)
                assert sha(candidate.read_bytes())==expected,(path,name)
                count+=1
        history.append(dict(manifest=str(path),reverified_artifact_hashes=count))
    manifests=['golden_validation_manifest.json','fixture_golden_manifest.json','phase4_golden_manifest.json']
    for name in manifests:
        m=json.loads((OUT/name).read_bytes())
        for row in m.get('histories',m.get('rows',[])):read(row)
    controls=json.loads((OUT/'phase6_controls.json').read_bytes())
    for group in controls['groups']:read(group['input'])
    eq=json.loads((OUT/'semantic_equivalence_results.json').read_bytes())
    assert eq['VALIDATION_SEMANTIC_MISMATCH_COUNT']==0
    assert len(eq['phase6_controls'])==200 and all(x['match'] for x in eq['phase6_controls'])
    assert eq['projection_sha256']==sha((OUT/'semantic_projection.json').read_bytes())
    assert all(x['claims_match'] and x['graph_match'] for x in eq['histories'])
    assert all(x['match'] for x in eq['phase4'])
    pipeline=json.loads((OUT/'full_pipeline_profile.json').read_bytes());assert pipeline['downstream_exact']
    assert pipeline['phase9']['downstream_hashes']==json.loads(Path('experiments/phase8/routing_optimization_v1/downstream_baseline_hashes.json').read_bytes())
    stress=json.loads((OUT/'validator_stress_results.json').read_bytes());assert stress['failed']==0
    from evidence_first_soc.investigation.context import implementation_hash
    assert implementation_hash()==json.loads(__import__('gzip').decompress((OUT/next(r for r in json.loads((OUT/'golden_validation_manifest.json').read_bytes())['histories'] if r['name']=='phase5_request_only')['file']).read_bytes()))['envelope']['implementation_sha256']
    generation=json.loads(Path('experiments/phase6/heterogeneous_history_validation_v1/history_generation_manifest.json').read_bytes())
    for row in generation['histories']:
        for source,path in row['paths'].items():
            assert sha(Path(path).read_bytes())==row['sha256'][source],path
    # Phase-8 routing/quality reference checks are independent of validator timing.
    p8=Path('experiments/phase8/routing_optimization_v1');baseline=json.loads((p8/'baseline_hashes.json').read_bytes())
    quality=json.loads((p8/'quality_metric_reproduction.json').read_bytes())
    assert quality['all_per_history_metrics_exact']
    for row in baseline['histories']:
        assert quality['histories'][row['history']]==row['quality']
        for section in row['sections'].values():
            data=(p8/section['file']).read_bytes();assert sha(data)==section['file_sha256'];assert sha(__import__('gzip').decompress(data))==section['semantic_sha256']
    return frozen,history

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--seal',action='store_true');ap.add_argument('--post-commit',action='store_true');a=ap.parse_args();frozen,history=checks()
    if a.seal:
        from evidence_first_soc.claim_validation.context import code_hash
        artifacts={str(p.relative_to(OUT)):sha(p.read_bytes()) for p in OUT.rglob('*') if p.is_file() and p.name!='integrity_manifest.json'}
        sources={str(p):sha(p.read_bytes()) for folder in ['src','scripts','tests','docs'] for p in Path(folder).rglob('*') if p.is_file() and p.suffix in ['.py','.md'] and '__pycache__' not in str(p)}
        write('integrity_manifest.json',dict(starting_head=START,historical_tags=frozen['tags'],artifact_sha256=artifacts,implementation_sha256=sources,validator_code_sha256=code_hash(),historical_manifest_checks=history,historical_artifacts_unchanged=True,historical_investigation_package_unchanged=True,routing_correlation_context_policies_unchanged=True,model_artifacts_unchanged=True,golden_baseline_preserved=True,deterministic_replay=True,VALIDATION_SEMANTIC_MISMATCH_COUNT=0,LOCAL_MODEL_DECISION='STOP_LOCAL_MODEL_LINE',FRONTIER_COMPARATOR='NOT_JUSTIFIED_YET',PROVIDER_CALLS=0,network_policy='All evaluation harnesses block socket connect/connect_ex; no provider client is imported or invoked.',post_commit='Require one local commit with parent starting_head and clean tree; self hash excluded.'))
    else:
        integrity=json.loads((OUT/'integrity_manifest.json').read_bytes())
        for prefix,key in [(OUT,'artifact_sha256'),(Path('.'),'implementation_sha256')]:
            for name,expected in integrity[key].items():assert sha((prefix/name).read_bytes())==expected,name
    if a.post_commit:
        assert git('rev-parse','HEAD^')==START
        assert not git('status','--porcelain')
    print('PASS: historical tags/artifacts, original validator/broker/context code, golden references, all 200 controls, Phase-4 replay, Phase-8 quality/downstream bindings'+('; clean one-commit tree' if a.post_commit else ''))
if __name__=='__main__':main()
