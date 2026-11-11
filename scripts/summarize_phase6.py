"""Summarize measured Phase-6 JSON without changing any evaluation decisions."""
import hashlib
import json
from pathlib import Path
import sys
from collections import defaultdict
from statistics import median
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'src'))
from evidence_first_soc.history.fixtures import generate
from evidence_first_soc.model_eval.packet import canonical
OUT=ROOT/'experiments/phase6/heterogeneous_history_validation_v1'

def read(name):return json.loads((OUT/name).read_bytes())

def main():
    quality=read('case_quality_results.json')['histories']
    budgets=read('context_budget_results.json')['cases']; ablations=read('context_ablation_results.json')['cases']
    perf=read('performance_results.json'); nexts=read('next_evidence_results.json'); disclosure=read('progressive_disclosure_results.json')['cases']
    tp=sum(x['true_positive_pairs'] for x in quality.values()); predicted=sum(x['predicted_pairs'] for x in quality.values()); true=sum(x['true_pairs'] for x in quality.values())
    merges=sum(x['over_merge_count'] for x in quality.values()); splits=sum(x['over_split_count'] for x in quality.values())
    def totals(rows,key):
        groups=defaultdict(lambda:defaultdict(int))
        for r in rows:
            for name in ('relevant_contextual_events_in_history','relevant_contextual_events_available','relevant_contextual_events_selected','irrelevant_contextual_events_selected','task_required_available','task_required_retained','deferred_contextual_events'):
                groups[r[key]][name]+=r[name]
        return dict(groups)
    bt=totals(budgets,'budget'); at=totals(ablations,'ablation')
    qs='\n'.join(f"| {name} | {q['events']} | {q['cases']} | {q['pairwise_precision'] if q['pairwise_precision'] is not None else 'N/A'} | {q['pairwise_recall'] if q['pairwise_recall'] is not None else 'N/A'} | {q['over_merge_count']} | {q['over_split_count']} |" for name,q in quality.items())
    bs='\n'.join(f"| {n} | {q['relevant_contextual_events_selected']} / {q['relevant_contextual_events_in_history']} | {q['irrelevant_contextual_events_selected']} | {q['task_required_retained']} / {q['task_required_available']} | {q['deferred_contextual_events']} |" for n,q in sorted(bt.items()))
    abs='\n'.join(f"| {n} | {q['relevant_contextual_events_selected']} | {q['irrelevant_contextual_events_selected']} | {q['task_required_retained']} |" for n,q in sorted(at.items()))
    ps='\n'.join(f"| {n} | {p['observations']} | {p['p50_seconds']:.6f} | {p['p95_seconds']:.6f} | {p['max_seconds']:.6f} |" for n,p in sorted(perf['stages'].items()))
    views=[d for d in disclosure if 'collapsed_analyst_view_bytes' in d]
    view_ratio=sum(d['collapsed_analyst_view_bytes'] for d in views)/sum(d['full_analyst_view_bytes'] for d in views)
    summary=dict(events=sum(q['events'] for q in quality.values()),histories=len(quality),cases=sum(q['cases'] for q in quality.values()),
        micro_pairwise_precision=tp/predicted if predicted else None,micro_pairwise_recall=tp/true if true else None,
        over_merge_count=merges,over_split_count=splits,budget_totals=bt,ablation_totals=at,next_evidence_counts=nexts['counts'],
        collapsed_to_full_analyst_view_ratio=view_ratio,raw_reference_coverage_percent=100,initial_reference_view_percent_median=median(d['percentage_initially_shown'] for d in disclosure),
        recommended_next_direction='IMPROVE_DETERMINISTIC_CORRELATION')
    (OUT/'summary.json').write_bytes(json.dumps(summary,sort_keys=True,indent=2).encode()+b'\n')
    report=f'''# Phase-6 architecture decision

Principal next direction: **IMPROVE_DETERMINISTIC_CORRELATION**.

The frozen policy reproduces deterministically but does not consistently preserve
synthetic episode boundaries. Same-destination weak links merge unrelated process
episodes, and transitive weak-link paths accumulate unrelated background activity.
Missing stable process/clock/source joins also fragment deliberately generated
episodes. Context can surface adjacent records, but cannot repair core membership.
A later separately authorized phase should review these policy failures against
this preserved baseline before building an analyst dashboard or adding AI.

## Measured core quality

{summary['histories']} histories, {summary['events']} events, {summary['cases']} cases.
Micro pairwise precision: {summary['micro_pairwise_precision']:.6f}; recall:
{summary['micro_pairwise_recall']:.6f}. Over-merges: {merges}; fragmented episodes:
{splits}. These totals include independent singleton background truth and must not
be interpreted as attack detection accuracy. Purity and episode completeness are
recorded per history in the JSON; averages over many singleton cases can mask
serious boundary errors.

| History | Events | Cases | Pair precision | Pair recall | Over-merges | Over-splits |
|---|---:|---:|---:|---:|---:|---:|
{qs}

## Context budget tradeoff

Counts below are summed case-context associations, not unique source events.
The denominator is all same-episode context in the history, including evidence
outside the discovery window. The per-reason cap remains 10 at every budget.
No production default is selected or changed from these engineering fixtures.

| Budget | Relevant selected / all relevant | Irrelevant selected | Required retained / required | Deferred |
|---|---:|---:|---:|---:|
{bs}

| Rank-only ablation at budget 20 | Relevant selected | Irrelevant selected | Required retained |
|---|---:|---:|---:|
{abs}

An unchanged ablation score means no measured contribution in this fixture and
candidate population, not that the signal is generally dispensable. Temporal
score is often constant inside the nominal window; removing it cannot then change
ordering. The scoped-identity ablation does not remove shared-literal discovery. Budget 5
weakly dominates the larger budgets on these measured retention/noise counts;
this limited, discovery-saturated suite does not justify a universal default.

## Next evidence, display and provenance

Next-evidence classifications: `{json.dumps(nexts['counts'],sort_keys=True)}`.
Episode/category availability adjudicates suggestions without model judgment.
The ledger cannot certify calibration, identity proof or successful outcomes;
CANNOT_DETERMINE is retained for those proof questions. Background-only suggestions
are not adjudicated in this V1.

Collapsed analyst JSON totals {view_ratio:.4%} of the detailed Phase-5 text bytes
on the episode cases measured. Median initial core/context reference-list size
is {summary['initial_reference_view_percent_median']:.6f}% of that case's complete
source history bytes (a history-size-dependent denominator). Every final case also has exact source, raw,
normalized and initial reference-view byte measurements. All {summary['events']}
raw references were verified. Low initial display volume is a presentation result,
not a security claim. Token counts are unmeasured; bytes are exact.

Historical IDs/revisions/snapshots, previous/next, timestamp state, merge/split
lineage, diff, event/context history, hypothesis/claim history, claim-to-raw trace
and raw-to-case/claim/hypothesis lookup are implemented. Stable content-bound
cursors paginate case/event/context/graph/raw-reference results. Rich archives are
validated on episode prefixes; full histories undergo deterministic batch graph
and membership replay. Complete current graph/journal bundles are also published
for all histories and indexed in current_view_manifest.json. This does not benchmark a full rich 5,000-event archive.

## Performance and storage

Wall-clock seconds; correlated observations on this one lab process, not service
SLOs. P95 is descriptive; the report includes sample counts and measured workload
throughput. Routing uses its existing configurable max_events=10000 for this run.

| Stage | Observations | p50 s | p95 s | max s |
|---|---:|---:|---:|---:|
{ps}

Peak process RSS: {perf['peak_process_rss_kib']} KiB. Graph updates rebuild the
snapshot. Routing still materializes pairwise relations, and generalized claim
validation repeatedly expands a whole-snapshot visibility view. Pagination bounds
display but still hashes complete results. The legacy combined graph exporter
also rehashes the complete journal per edge; its large export was interrupted.
The Phase-6 current-view publisher writes the identical canonical graph/journal
contracts and leaves that optional export on demand, preserving frozen graph IDs.
Those costs precede any claim of
enterprise or low-latency streaming scalability.

**Storage recommendation:** retain exact-byte files plus DuckDB for one serialized
student/lab writer. Do not migrate in Phase 6. PostgreSQL would clearly help atomic
multi-record publication, concurrent ingestion and indexed revision lookup if
those become requirements, but would not cure the observed grouping or repeated
whole-snapshot processing costs. Current exclusive writes and replaceable pointers
lack transaction-wide crash recovery and writer coordination. Multi-process writes
and full DuckDB indexing throughput were not benchmarked; adequacy is scoped to
the reproducible single-writer fixture workflow, not a concurrent SOC service.

## Answers to the Phase-6 questions

A. Cases are exactly reproducible across prefix replays; semantic boundaries have
measured over-merges and over-splits.

B. Identity safeguards protect distinct hosts/principals and unresolved PID/time
joins, but weak-link accumulation can still erase useful incident boundaries.

C. Bounded context recovers some same-episode neighbors. Discovery misses and noisy
inclusion remain; larger budgets do not change core boundaries.

D. All normalized events retain verified original raw provenance. Historical
claim/reverse navigation is exercised on archived episode snapshots.

E. Immutable navigation and replay work at the documented archived/replay scopes;
full-history rich archive scaling remains unmeasured.

F. Frozen weak-link grouping, routing pair enumeration, repeated full-snapshot
claim validation, result hashing and single-writer publication are the demonstrated
or source-identified bottlenecks. No semantic-model task is justified by them.

LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE

FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET

PROVIDER_CALLS = 0
'''
    (OUT/'architecture_decision.md').write_text(report)
    evolution=[]
    for h in read('history_replay_results.json')['histories']:
        previous=[]; lower=0
        for batch in h['batches']:
            for row in batch['evolution']:
                parents=[p for p in previous if set(p['core'])&set(row['core'])]
                evolution.append(dict(history_id=h['history_id'],event_index=batch['event_index'],case_id=row['case_id'],
                    predecessor_case_ids=[p['case_id'] for p in parents],
                    creation_interval=[lower+1,batch['event_index']] if not parents else None,
                    context_first_observation_interval=[lower+1,batch['event_index']] if row['context'] and not any(p['context'] for p in parents) else None,
                    hypothesis_state_changed=not parents or any(p['hypotheses']!=row['hypotheses'] for p in parents),
                    next_evidence_changed=not parents or any(p['next_evidence']!=row['next_evidence'] for p in parents)))
            previous=batch['evolution'];lower=batch['event_index']
    (OUT/'replay_navigation_summary.json').write_text(json.dumps(dict(source='history_replay_results.json',scope='episode-intersecting cases; intervals are arrival indexes, not source-clock order',cases=evolution),sort_keys=True,indent=2)+'\n')
    # Retain generated external-style source bytes, separately from raw runtime stores.
    for h in read('history_generation_manifest.json')['histories']:
        records,_=generate(h['template'],h['scale'])
        directory=OUT/'histories'/h['history_id'];directory.mkdir(parents=True,exist_ok=True)
        for source,sha in h['sha256'].items():
            data=b''.join(canonical(row)+b'\n' for src,row in records if src==source)
            assert hashlib.sha256(data).hexdigest()==sha
            (directory/(source+'.jsonl')).write_bytes(data)
    integrity=read('integrity_manifest.json')
    integrity['artifact_sha256']={str(p.relative_to(OUT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in OUT.rglob('*') if p.is_file() and p.name!='integrity_manifest.json'}
    files=list((ROOT/'src/evidence_first_soc/history').glob('*.py'))+[ROOT/'scripts/validate_phase6.py',ROOT/'scripts/summarize_phase6.py',ROOT/'scripts/publish_phase6_views.py',ROOT/'src/evidence_first_soc/cli/__init__.py']
    integrity['implementation_sha256']={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    (OUT/'integrity_manifest.json').write_bytes(json.dumps(integrity,sort_keys=True,indent=2).encode()+b'\n')
    print(json.dumps(summary,sort_keys=True))

if __name__=='__main__':main()
