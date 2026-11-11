"""Local Phase-10 custody, historical files, tags and final one-commit check."""
import json,subprocess,sys
from pathlib import Path
from phase10_baseline import OUT,START,sha,write

def git(*a):return subprocess.check_output(['git',*a]).decode().strip()
def main():
    assert git('branch','--show-current')=='phase10/graph-optimization'
    assert git('rev-parse','evidence-first-soc-phase9-v1^{}')==START
    frozen=json.loads((OUT/'historical_freeze.json').read_bytes());assert git('show-ref','--tags')==frozen['tags'].strip()
    allowed={'src/evidence_first_soc/temporal_graph/builder.py','src/evidence_first_soc/claim_validation/pipeline.py','src/evidence_first_soc/history/navigation.py'}
    changed={p for p,h in frozen['files'].items() if sha(Path(p).read_bytes())!=h};assert changed==allowed,changed
    m=json.loads((OUT/'golden_graph_manifest.json').read_bytes())
    for r in m['references']:assert sha(Path(r['file']).read_bytes())==r['sha256'],r['file']
    for r in m['graphs']:
        import gzip
        data=(OUT/r['file']).read_bytes();assert sha(data)==r['sha256'];assert sha(gzip.decompress(data))==r['semantic_sha256']
    # Actual source histories, including untracked cached input files.
    generation=json.loads(Path('experiments/phase6/heterogeneous_history_validation_v1/history_generation_manifest.json').read_bytes())
    for r in generation['histories']:
        for source,p in r['paths'].items():assert sha(Path(p).read_bytes())==r['sha256'][source],p
    for r in json.loads(Path('experiments/phase7/deterministic_correlation_redesign_v1/heldout_generation_manifest.json').read_bytes())['histories']:
        # All original tracked held-out records were covered by historical_freeze.
        assert sha((Path('experiments/phase7/deterministic_correlation_redesign_v1')/r['records']).read_bytes())==r['sha256']
    eq=json.loads((OUT/'semantic_equivalence_results.json').read_bytes());assert eq['complete']
    assert eq['GRAPH_SEMANTIC_MISMATCH_COUNT']==eq['DOWNSTREAM_SEMANTIC_MISMATCH_COUNT']==0
    quality=json.loads((OUT/'quality/quality_metric_reproduction.json').read_bytes());assert quality['all_per_history_metrics_exact']
    old=json.loads(Path('experiments/phase8/routing_optimization_v1/quality_metric_reproduction.json').read_bytes());assert quality==old
    assert json.loads((OUT/'full_pipeline_profile.json').read_bytes())['downstream_exact']
    assert json.loads((OUT/'stress_results.json').read_bytes())['failed']==0
    assert json.loads((OUT/'historical_replay_results.json').read_bytes())['mismatch_count']==0
    assert json.loads((OUT/'validation_results.json').read_bytes())['passed']==336
    if '--seal' in sys.argv:
        artifacts={str(p.relative_to(OUT)):sha(p.read_bytes()) for p in OUT.rglob('*') if p.is_file() and p.name!='integrity_manifest.json'}
        source={str(p):sha(p.read_bytes()) for folder in ['src','scripts','tests','docs'] for p in Path(folder).rglob('*') if p.is_file() and p.suffix in ('.py','.md') and '__pycache__' not in str(p)}
        write('integrity_manifest.json',dict(starting_head=START,historical_tags=frozen['tags'],artifact_sha256=artifacts,implementation_sha256=source,historical_artifacts_unchanged=True,phase9_tag_unchanged=True,source_histories_unchanged=True,routing_validation_policies_unchanged=True,graph_semantic_mismatches=0,downstream_semantic_mismatches=0,LOCAL_MODEL_DECISION='STOP_LOCAL_MODEL_LINE',FRONTIER_COMPARATOR='NOT_JUSTIFIED_YET',PROVIDER_CALLS=0,commit_rule='One local commit whose parent is starting_head; clean tree; no push. Commit hash is intentionally not self-referential.'))
    else:
        seal=json.loads((OUT/'integrity_manifest.json').read_bytes())
        for root,key in [(OUT,'artifact_sha256'),(Path('.'),'implementation_sha256')]:
            for p,h in seal[key].items():assert sha((root/p).read_bytes())==h,p
    if '--post-commit' in sys.argv:
        assert git('rev-parse','HEAD^')==START
        assert not git('status','--porcelain')
    print('PASS historical tags/artifacts/source histories, graph/downstream/quality equality, custody'+('; clean one-commit tree' if '--post-commit' in sys.argv else ''))
if __name__=='__main__':main()
