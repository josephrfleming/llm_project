"""Offline Phase-7 custody checks; --seal writes only the new integrity manifest."""
import argparse, hashlib, json, subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'experiments/phase7/deterministic_correlation_redesign_v1'
START='0b79416c9d81ebefbeb2f2e309a63f3f2d66cbe7'
def git(*args): return subprocess.check_output(['git',*args],cwd=ROOT)
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    p=argparse.ArgumentParser(); p.add_argument('--seal',action='store_true'); p.add_argument('--post-commit',action='store_true'); a=p.parse_args()
    assert git('branch','--show-current').decode().strip()=='phase7/deterministic-correlation-redesign'
    assert git('rev-parse','evidence-first-soc-phase6-v1^{}').decode().strip()==START
    frozen=json.loads((OUT/'historical_freeze.json').read_bytes()); assert git('show-ref','--tags').decode()==frozen['historical_tags']
    preserved={}
    for name in git('ls-tree','-r','--name-only',START,'experiments','tests/fixtures').decode().splitlines():
        data=git('show',START+':'+name); assert (ROOT/name).read_bytes()==data,name
        preserved[name]=hashlib.sha256(data).hexdigest()
    historical={}
    for name in git('ls-tree','-r','--name-only',START,'src/evidence_first_soc/temporal_graph').decode().splitlines():
        target=ROOT/name.replace('temporal_graph/','correlation/historical_v3/')
        assert target.read_bytes()==git('show',START+':'+name),name
        historical[str(target.relative_to(ROOT))]=sha(target)
    manifest=json.loads((OUT/'heldout_generation_manifest.json').read_bytes()); selection=json.loads((OUT/'selection.json').read_bytes())
    assert sha(OUT/'heldout_generation_manifest.json')==selection['heldout_manifest_sha256']
    assert sha(OUT/'development_policy_results.json')==selection['development_results_sha256']
    assert sha(OUT/'heldout_ground_truth_ledger.json')==manifest['ground_truth_sha256']
    for row in manifest['histories']:
        assert sha(OUT/row['records'])==row['sha256']
        text=(OUT/row['records']).read_text()
        assert all(k not in text for k in ('episode_id','history_id','benign_background','task_required','causal_relation','intended_episode_membership'))
    results=json.loads((OUT/'heldout_results.json').read_bytes()); assert results['policy']==selection['selected_policy']
    correction=json.loads((OUT/'replay_correction_record.json').read_bytes()); assert correction['quality_identical_after_replay_repair']
    assert results['aggregate']==correction['first_pass_heldout_aggregate']
    if a.seal:
        artifacts={str(p.relative_to(OUT)):sha(p) for p in OUT.rglob('*') if p.is_file() and p.name!='integrity_manifest.json'}
        implementation={str(p.relative_to(ROOT)):sha(p) for folder in ('src','scripts','tests','docs') for p in (ROOT/folder).rglob('*') if p.is_file() and '__pycache__' not in str(p) and p.suffix in ('.py','.md')}
        record=dict(starting_head=START,historical_tags=frozen['historical_tags'],historical_unchanged_sha256=preserved,historical_replay_implementation=historical,artifact_sha256=artifacts,implementation_sha256=implementation,
            PHASE_6_CORRELATION_BASELINE='HIGH_RECALL_LOW_PRECISION',PRINCIPAL_FAILURE='WEAK_LINK_ACCUMULATION',
            LOCAL_MODEL_DECISION='STOP_LOCAL_MODEL_LINE',FRONTIER_COMPARATOR='NOT_JUSTIFIED_YET',PROVIDER_CALLS=0,network_connect_attempts=0,
            split_binding_verified=True,ground_truth_absent_from_router_visible_evidence=True,policy_replay_verified=True,
            contextual_provenance_complete=True,raw_provenance_complete=True,automatic_context_recovery_complete=False,
            recommended_next_direction='OPTIMIZE_ROUTING_NEXT',commit_validation='Run --post-commit; require clean tree and HEAD parent equal starting_head. Manifest does not hash itself.')
        (OUT/'integrity_manifest.json').write_text(json.dumps(record,sort_keys=True,indent=2)+'\n')
    else:
        integrity=json.loads((OUT/'integrity_manifest.json').read_bytes())
        for base,key in [(OUT,'artifact_sha256'),(ROOT,'implementation_sha256')]:
            for path,expected in integrity[key].items(): assert sha(base/path)==expected,path
    if a.post_commit:
        assert git('rev-parse','HEAD^').decode().strip()==START
        assert not git('status','--porcelain').strip()
    print('PASS: historical custody, tags, model artifacts, split binding, truth isolation, policy result binding'+('; clean one-commit tree' if a.post_commit else ''))
if __name__=='__main__': main()
