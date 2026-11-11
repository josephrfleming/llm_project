"""Verify Phase-8 custody, exact golden bindings and a clean local one-commit result."""
import argparse,gzip,json,subprocess,hashlib
from pathlib import Path
from phase8_baseline import OUT,START,sha,write,POLICY

def git(*args):return subprocess.check_output(['git',*args]).decode().strip()
def checks():
    assert git('branch','--show-current')=='phase8/routing-optimization'
    assert git('rev-parse','evidence-first-soc-phase7-v1^{}')==START
    frozen=json.loads((OUT/'historical_freeze.json').read_bytes())
    assert git('show-ref','--tags')==frozen['tags'].strip()
    changed=[]
    for path,expected in frozen['files'].items():
        if sha(Path(path).read_bytes())!=expected: changed.append(path)
    assert changed==['src/evidence_first_soc/cli/__init__.py'],changed
    generation=json.loads(Path('experiments/phase6/heterogeneous_history_validation_v1/history_generation_manifest.json').read_bytes())
    for row in generation['histories']:
        for source,path in row['paths'].items(): assert sha(Path(path).read_bytes())==row['sha256'][source],path
    baseline=json.loads((OUT/'baseline_hashes.json').read_bytes())
    assert baseline['starting_head']==START and baseline['policy']==POLICY
    for row in baseline['histories']:
        for name,section in row['sections'].items():
            data=(OUT/section['file']).read_bytes()
            assert sha(data)==section['file_sha256']
            assert sha(gzip.decompress(data))==section['semantic_sha256']
    freeze=json.loads((OUT/'implementation_freeze.json').read_bytes())
    from evidence_first_soc.routing.indexed import code_hash
    assert freeze['code_sha256']==code_hash()
    assert freeze['baseline_sha256']==sha((OUT/'baseline_hashes.json').read_bytes())
    eq=json.loads((OUT/'equivalence_results.json').read_bytes())
    assert eq['SEMANTIC_MISMATCH_COUNT']==0 and len(eq['histories'])==22
    assert all(not r['semantic_mismatches'] for r in eq['histories'])
    quality=json.loads((OUT/'quality_metric_reproduction.json').read_bytes())
    assert quality['all_per_history_metrics_exact']
    for row in baseline['histories']: assert quality['histories'][row['history']]==row['quality']
    p7=Path('experiments/phase7/deterministic_correlation_redesign_v1')
    assert json.loads((p7/'selection.json').read_bytes())['selected_policy']==POLICY
    assert json.loads((OUT/'legacy_pipeline.json').read_bytes())['downstream_hashes']==json.loads((OUT/'optimized_pipeline.json').read_bytes())['downstream_hashes']
    for folder in (OUT/'golden',):
      for path in folder.glob('*.routing.json.gz'):
        run=json.loads(gzip.decompress(path.read_bytes()))
        encoded=json.dumps(run['events'])
        assert all(k not in encoded for k in ('episode_id','intended_episode_membership','benign_background','task_required','causal_relation','history_id'))
    return frozen

def main():
    p=argparse.ArgumentParser();p.add_argument('--seal',action='store_true');p.add_argument('--post-commit',action='store_true');a=p.parse_args();frozen=checks()
    if a.seal:
        artifacts={str(p.relative_to(OUT)):sha(p.read_bytes()) for p in OUT.rglob('*') if p.is_file() and p.name!='integrity_manifest.json'}
        implementation={str(p):sha(p.read_bytes()) for folder in ('src','scripts','tests','docs') for p in Path(folder).rglob('*') if p.is_file() and p.suffix in ('.py','.md') and '__pycache__' not in str(p)}
        write('integrity_manifest.json',dict(starting_head=START,historical_tags=frozen['tags'],artifact_sha256=artifacts,implementation_sha256=implementation,
            historical_files_freeze_sha256=sha((OUT/'historical_freeze.json').read_bytes()),historical_source_changes=['CLI registration only; scientific and legacy source unchanged'],SEMANTIC_MISMATCH_COUNT=0,
            source_histories_unchanged=True,phase7_artifacts_unchanged=True,ground_truth_absent_from_production_routing_inputs=True,deterministic_replay=True,policy=POLICY,grouping_threshold=4,
            LOCAL_MODEL_DECISION='STOP_LOCAL_MODEL_LINE',FRONTIER_COMPARATOR='NOT_JUSTIFIED_YET',PROVIDER_CALLS=0,network_connect_attempts=0,
            post_commit_validation='Require HEAD parent equal starting_head, branch unchanged, hashes/tags intact and working tree clean. Manifest excludes itself.'))
    else:
        integrity=json.loads((OUT/'integrity_manifest.json').read_bytes())
        for prefix,key in [(OUT,'artifact_sha256'),(Path('.'),'implementation_sha256')]:
            for name,expected in integrity[key].items():assert sha((prefix/name).read_bytes())==expected,name
    if a.post_commit:
        assert git('rev-parse','HEAD^')==START
        assert not git('status','--porcelain')
    print('PASS: historical tags/artifacts/source custody, all 22 golden snapshots, exact quality, downstream replay, frozen policy/index code, truth isolation'+('; clean one-commit tree' if a.post_commit else ''))
if __name__=='__main__': main()
