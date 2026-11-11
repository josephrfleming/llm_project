"""Exhaustive independent-batch evaluation, using local processes, not agents."""
import json
import math
import subprocess
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from phase11b_replay import ROOT, OUT, WORK, report, write, custody

WORKERS=8


def sumdict(values):
    c=Counter()
    for value in values: c.update(value)
    return dict(c)


def median_hist(h):
    values=sorted((int(k),v) for k,v in h.items()); n=sum(v for _,v in values)
    def at(pos):
        for value,count in values:
            if pos<count: return value
            pos-=count
    return (at((n-1)//2)+at(n//2))/2


def merge(elapsed):
    dirs=[WORK/'parallel'/f'{i:02d}' for i in range(WORKERS)]
    def reads(name): return [json.loads((d/'reports'/(name+'.json')).read_text()) for d in dirs]
    private=[json.loads((d/'aggregate.private.json').read_text()) for d in dirs]
    cases_private=[dict(row,worker=i,global_batch=row['batch']*WORKERS+i) for i,d in enumerate(dirs) for row in json.loads((d/'cases.json').read_text())]
    manifests=[json.loads((d/'batch_manifest.json').read_text()) for d in dirs]
    ids=[eid for m in manifests for batch in m['batches'] for eid in batch]
    expected={r['event_id'] for r in json.loads((WORK/'records.json').read_text()) if r['state'] in ('ACCEPTED','PARTIALLY_SUPPORTED')}
    assert len(ids)==len(set(ids))==12298 and set(ids)==expected
    assert len(cases_private)==len({c['case_id'] for c in cases_private})==12298
    assert all(c['investigation_measured'] for c in cases_private)
    write(WORK/'cases.json',cases_private)
    scope=dict(scope='Sum of 50 nonoverlapping chronological bounded runs; not a global capture graph',batch_size=250,batches=50,events=12298,cross_batch_relationships='NOT_EVALUATED',dropped_supported_events=0,dns_sampled_or_aggregated=0,local_worker_processes=WORKERS)
    allcounts={k:sumdict(x['counts'].get(k,{}) for x in private) for k in {k for x in private for k in x['counts']}}
    write(WORK/'aggregate.private.json',dict(counts=allcounts))
    a=reads('routing_results'); v=dict(a[0],**scope)
    for k in ['distribution','signals','missing_required_fields']: v[k]=sumdict(x[k] for x in a)
    v['distribution']={k:v['distribution'].get(k,0) for k in ['IGNORE','RETAIN','INVESTIGATE','INSUFFICIENT_EVIDENCE']}
    report('routing_results',v)
    a=reads('sigma_results'); v=dict(a[0],**scope)
    for k in ['evaluations','evaluable']: v[k]=sum(x[k] for x in a)
    for k in ['distribution','missing_fields']: v[k]=sumdict(x[k] for x in a)
    v['source_enum_distribution']={k:v['distribution'].get(k,0) for k in ['MATCH','NO_MATCH','INDETERMINATE_MISSING_FIELD','UNSUPPORTED_RULE','MALFORMED_INPUT']}
    v['distribution']={('MALFORMED' if k=='MALFORMED_INPUT' else k):n for k,n in v['source_enum_distribution'].items()}
    assert all(x['rules']==a[0]['rules'] for x in a); report('sigma_results',v)
    a=reads('graph_results'); v=dict(a[0],**scope)
    for k in ['nodes','edges','unresolved_identities','uid_supported_relations','GRAPH_SEMANTIC_ERRORS']: v[k]=sum(x[k] for x in a)
    for k in ['nodes_by_type','edges_by_type','hardness','identity_strengths','weak_bridge_attempts']: v[k]=sumdict(x[k] for x in a)
    nodes={k:t for x in private for k,t in x['node_unique'].items()}; edges={i for x in private for i in x['edge_unique']}
    degree=Counter(sumdict(x['node_degrees'] for x in private))
    v.update(unique_node_ids=len(nodes),unique_edge_ids=len(edges),unique_nodes_by_type=dict(Counter(nodes.values())),
        highest_degree_entities=[dict(node_id=k,degree=n,node_type=nodes[k]) for k,n in degree.most_common() if nodes[k] not in ('EVENT','CANDIDATE','RAW_RECORD','SENSOR')][:10],
        degree_definition='summed incidence across bounded snapshots; not degree in a full-capture graph')
    report('graph_results',v)
    a=reads('case_results'); v=dict(a[0],**scope)
    for k in ['cases','singleton','multi_event','rejected_bridge_attempts']: v[k]=sum(x[k] for x in a)
    for k in ['core_size_distribution','warnings','rejected_criteria']: v[k]=sumdict(x[k] for x in a)
    v['median_core']=median_hist(v['core_size_distribution']); v['maximum_core']=max(x['maximum_core'] for x in a)
    # All observed cores are singleton; this also independently establishes p95.
    assert v['core_size_distribution']=={'1':12298}; v['p95_core']=1
    report('case_results',v)
    a=reads('context_results'); v=dict(a[0],**scope)
    for k in ['cases_evaluated','selected','deferred']: v[k]=sum(x[k] for x in a)
    for k in ['maximum_context','maximum_candidates']: v[k]=max(x[k] for x in a)
    for k in ['context_size_distribution','deferred_size_distribution','relevance_reasons','nonmembership_reasons','raw_reference_coverage','selected_by_source_family','deferred_by_source_family']: v[k]=sumdict(x[k] for x in a)
    v['median_context']=median_hist(v['context_size_distribution']); report('context_results',v)
    a=reads('next_evidence_results'); v=dict(a[0],**scope)
    for k in ['cases_evaluated','cases_not_investigated']: v[k]=sum(x[k] for x in a)
    for k in ['availability','categories']: v[k]=sumdict(x[k] for x in a)
    assert v['cases_not_investigated']==0; report('next_evidence_results',v)
    a=reads('claim_validation_results'); v=dict(a[0],**scope)
    for k in ['cases_evaluated','cases_not_investigated','claims','unique_claim_ids','referential_failures','provenance_failures']: v[k]=sum(x[k] for x in a)
    for k in ['statuses','claim_node_types','hypothesis_statuses']: v[k]=sumdict(x[k] for x in a)
    v['all_measured_graphs_evidentially_valid']=all(x['all_measured_graphs_evidentially_valid'] for x in a)
    assert v['cases_not_investigated']==0; report('claim_validation_results',v)
    a=reads('progressive_disclosure_results'); v=dict(a[0],**scope)
    for k in ['RAW_TRACEABILITY_SUCCESS','RAW_TRACEABILITY_TOTAL','all_normalized_traceability_success','all_normalized_traceability_total','reference_failures']: v[k]=sum(x[k] for x in a)
    v['samples']={f'worker{i:02d}_{k}':dict(sample,worker=i,global_batch=sample['batch']*WORKERS+i) for i,x in enumerate(a) for k,sample in x['samples'].items()}
    v['missing_sample_classes']=sorted(set.intersection(*(set(x['missing_sample_classes']) for x in a)))
    v['selection']='Within each deterministic worker batch sequence: first case ID satisfying each class and increasing maximum-context cases. All retained samples and trace-call counts are reported.'
    report('progressive_disclosure_results',v)
    a=reads('ipv4_ipv6_results'); v=dict(a[0]); v['batch_scope']=scope
    v['pipeline_checks']=sumdict(x['pipeline_checks'] for x in a); v['all_supported_endpoints_retained']=sum(x['all_supported_endpoints_retained'] for x in a)
    assert all(x['context_case_partition_verified'] for x in a); report('ipv4_ipv6_results',v)
    a=reads('performance_results'); v=dict(a[0],**scope)
    prep=json.loads((WORK/'prepare_timings.json').read_text()); stages=Counter(sumdict(x['stages_seconds'] for x in a)); stages.update(prep)
    exclusive=['json_validation','ingest','normalization','routing','graph_construction','anchor_binding','snapshot_preparation','grouping','context_index_preparation','hypotheses','context_selection','next_evidence','claim_creation','claim_validation','deterministic_rendering','broker_preparation']
    dominant=max(exclusive,key=lambda k:stages[k]); fraction=stages['snapshot_preparation']/sum(stages[k] for k in exclusive)
    v.update(stages_seconds=dict(stages),replay_wall_seconds=elapsed,prepare_measured_seconds=sum(prep.values()),total_measured_seconds=elapsed+sum(prep.values()),events_per_second=12298/(elapsed+sum(prep.values())),
        peak_rss_kib=max(x['peak_rss_kib'] for x in a),peak_rss_definition='maximum observed single-worker peak; not simultaneous combined process RSS',
        sum_worker_peak_rss_kib_upper_bound=sum(x['peak_rss_kib'] for x in a),
        dominant_named_stage=dominant,snapshot_fraction_of_named_exclusive_stages=fraction,
        snapshot_preparation_classification='DOMINANT' if dominant=='snapshot_preparation' else 'MATERIAL_BUT_NOT_DOMINANT' if fraction>=.1 else 'MINOR',
        batches_detail=[dict(b,worker=i,global_batch=b['batch']*WORKERS+i) for i,x in enumerate(a) for b in x['batches_detail']],
        stage_accounting='Stage seconds sum per-worker wall intervals, with nested graph_context/investigation totals. Concurrent stage sums are not elapsed time. Replay elapsed is launcher start to all worker completion; prepare stage time added once.',
        synthetic_comparison='Concurrent all-case real audit differs from sequential one-case Phase10 profile; no timing regression claim. Single-worker 250-case probe retained separately.')
    report('performance_results',v)
    custody()


def main():
    custody(); start=time.perf_counter(); jobs=[]
    for i in range(WORKERS):
        path=WORK/'parallel'/f'{i:02d}'; path.mkdir(parents=True,exist_ok=True)
        log=(path/'run.log').open('x')
        p=subprocess.Popen([sys.executable,str(ROOT/'scripts/phase11b_replay.py'),'replay','--shard',str(i),'--shards',str(WORKERS),'--exhaustive'],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
        jobs.append((p,log))
    while any(p.poll() is None for p,_ in jobs):
        if any(p.poll() not in (None,0) for p,_ in jobs):
            for p,_ in jobs:
                if p.poll() is None: p.terminate()
            raise RuntimeError('worker failed; inspect private worker log; no merge performed')
        time.sleep(1)
    assert all(p.returncode==0 for p,_ in jobs)
    elapsed=time.perf_counter()-start
    for _,log in jobs: log.close()
    write(WORK/'parallel_timing.json',dict(elapsed_seconds=elapsed,workers=WORKERS))
    merge(elapsed)
    print('EXHAUSTIVE_PARALLEL_REPLAY_COMPLETE',round(elapsed,3),flush=True)


if __name__=='__main__': main()
