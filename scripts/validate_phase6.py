"""Reproducible offline Phase-6 evaluation. No provider client or model transport."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import resource
import socket
import subprocess
import sys
from time import perf_counter
import tarfile
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'src'))
from evidence_first_soc.history.fixtures import generate, SCALES, SEED, TEMPLATES
from evidence_first_soc.history.metrics import quality, contextual, selection, next_judgment, ABLATIONS
from evidence_first_soc.history.navigation import Archive, page
from evidence_first_soc.history.cli import compact
from evidence_first_soc.ingest import ingest_file
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.storage import Store
from evidence_first_soc.temporal_graph.builder import build
from evidence_first_soc.temporal_graph.cases import build_cases, THRESHOLD
from evidence_first_soc.temporal_graph.hypotheses import derive
from evidence_first_soc.investigation import investigate
from evidence_first_soc.investigation.context import ContextIndex, select
from evidence_first_soc.investigation.models import Budget
from evidence_first_soc.investigation.broker import EvidenceBroker
from evidence_first_soc.investigation.validation import validate_claim
from evidence_first_soc.investigation.view import render
from evidence_first_soc.model_eval.packet import canonical, packet
from evidence_first_soc.routing.engine import route
from evidence_first_soc.routing.sigma import load_rules
from evidence_first_soc.routing.models import RoutingPolicy
ROUTING_POLICY=RoutingPolicy(max_events=10000)

START='b709b3e7a71578da310a1f30e06de21f0d00097e'
OUT=ROOT/'experiments/phase6/heterogeneous_history_validation_v1'
WORK=ROOT/'build/phase6'
WORKLOADS=[(s,'SMALL') for s in TEMPLATES]+[('B','MEDIUM'),('H','LARGE_FIXTURE')]
NOW=datetime(2026,9,8,tzinfo=timezone.utc)


def write(name,obj):
    # Large tables keep one JSON row per line; summaries remain readily reviewable.
    if name in ('context_budget_results.json','context_ablation_results.json','progressive_disclosure_results.json','ground_truth_ledger.json'):
        if isinstance(obj,list):
            data=b'[\n'+b',\n'.join(canonical(row) for row in obj)+b'\n]\n'
        else:
            parts=[]
            for key,value in sorted(obj.items()):
                encoded=b'[\n'+b',\n'.join(canonical(row) for row in value)+b'\n]' if isinstance(value,list) else canonical(value)
                parts.append(canonical(key)+b':'+encoded)
            data=b'{\n'+b',\n'.join(parts)+b'\n}\n'
        (OUT/name).write_bytes(data)
    else:
        (OUT/name).write_bytes(json.dumps(obj,sort_keys=True,indent=2,ensure_ascii=True).encode()+b'\n')


def git(*args): return subprocess.check_output(['git',*args],cwd=ROOT)


def ingest_history(scenario,scale,root=WORK):
    records,ledger=generate(scenario,scale)
    directory=root/f'HISTORY_{scenario}_{scale}'
    directory.mkdir(parents=True,exist_ok=True)
    store=Store(directory/'store'); paths={}; indexes=defaultdict(list)
    for i,(source,row) in enumerate(records): indexes[source].append((i,row))
    events=[None]*len(records); times={}; hashes={}
    for source, rows in sorted(indexes.items()):
        path=directory/(source+'.jsonl')
        data=b''.join(canonical(row)+b'\n' for _,row in rows)
        path.write_bytes(data); hashes[source]=hashlib.sha256(data).hexdigest(); paths[source]=str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path)
        start=perf_counter()
        with patch('evidence_first_soc.ingest.now',return_value=NOW): refs=ingest_file(path,source,'lab-'+source,store)
        times.setdefault('ingest',[]).append((perf_counter()-start,len(rows)))
        start=perf_counter()
        for (i,_),ref in zip(rows,refs):
            events[i]=normalize(ref,store.read_raw(ref.raw_record_id)); ledger[i]['event_id']=events[i].event_id
        times.setdefault('normalize',[]).append((perf_counter()-start,len(rows)))
    forbidden=('episode_id','intended_episode_membership','benign_background','task_required','causal_relation','history_id')
    assert all(not any(key in canonical(e.model_dump(mode='json')).decode() for key in forbidden) for e in events)
    assert records==generate(scenario,scale)[0]
    return store,events,ledger,dict(paths=paths,sha256=hashes,events=len(events),seed=SEED,template=scenario,scale=scale),times


def stress(store,graph,case,hs,env,claims):
    broker=EvidenceBroker(graph,case,env,store); p=packet(graph,case,hs,store)
    base=next((n for n in claims.nodes if n.node_type=='CLAIM'),None)
    if base is None: return []
    variants={'valid_control':{},'nonexistent_evidence':{'evidence_ids':('event_'+'0'*64,)},
      'wrong_namespace':{'evidence_ids':(base.provenance[0].raw_record_id,)},
      'outside_snapshot':{'evidence_ids':('event_'+'f'*64,)},
      'hard_assertion_from_soft':{'predicate':'PROCESS_OPENED_CONNECTION'},
      'completion_from_request':{'predicate':'RETRIEVAL_COMPLETED'},
      'false_clock_ordering':{'predicate':'AUTHENTICATION_PRECEDED_PROCESS'},
      'identity_promotion':{'predicate':'SAME_PRINCIPAL'}}
    result=[]
    for name,change in variants.items():
        claim=base.model_copy(update=change)
        verdict=validate_claim(claim,p,broker)
        passed=(verdict['status']=='SUPPORTED') == (name=='valid_control')
        assert passed,(name,verdict)
        result.append(dict(test=name,passed=passed,verdict=verdict))
    return result


def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--verify',action='store_true'); parser.add_argument('--post-commit',action='store_true'); a=parser.parse_args()
    assert git('branch','--show-current').decode().strip()=='phase6/heterogeneous-history-validation'
    assert THRESHOLD==4
    OUT.mkdir(parents=True,exist_ok=True)
    frozen={}
    with tarfile.open(fileobj=io.BytesIO(git('archive',START))) as tar:
        for m in tar.getmembers():
            if m.isfile() and (m.name.startswith(('experiments/','tests/fixtures/','src/evidence_first_soc/temporal_graph/','src/evidence_first_soc/investigation/','src/evidence_first_soc/routing/'))):
                data=tar.extractfile(m).read(); assert (ROOT/m.name).read_bytes()==data,m.name
                frozen[m.name]=hashlib.sha256(data).hexdigest()
    tags={tag:git('rev-parse',tag).decode().strip() for tag in git('tag','--list').decode().splitlines()}
    assert git('rev-parse','evidence-first-soc-phase5-v1^{}').decode().strip()==START
    if a.verify:
        integrity=json.loads((OUT/'integrity_manifest.json').read_bytes())
        assert tags==integrity['historical_tags']
        for path,sha in integrity.get('implementation_sha256',{}).items(): assert hashlib.sha256((ROOT/path).read_bytes()).hexdigest()==sha,path
        for path,sha in integrity['artifact_sha256'].items(): assert hashlib.sha256((OUT/path).read_bytes()).hexdigest()==sha,path
        for item in json.loads((OUT/'history_generation_manifest.json').read_bytes())['histories']:
            records,_=generate(item['template'],item['scale'])
            for source,sha in item['sha256'].items():
                data=b''.join(canonical(r)+b'\n' for src,r in records if src==source)
                assert hashlib.sha256(data).hexdigest()==sha
        if a.post_commit:
            assert git('rev-parse','HEAD^').decode().strip()==START
            assert not git('status','--porcelain').strip()
        print('Phase-6 integrity and generation verification PASS'); return
    manifest=[]; ledger_all=[]; qualities={}; budgets=[]; ablations=[]; nexts=[]; disclosures=[]; replays=[]; stresses=[]
    timings=defaultdict(list); perf_workloads=[]
    def timed(name, fn):
        start=perf_counter(); value=fn(); elapsed=perf_counter()-start; timings[name].append(elapsed)
        if elapsed>2: print('  stage',name,round(elapsed,3),'seconds',flush=True)
        return value
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')) as network, patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')) as network_ex:
        for scenario,scale in WORKLOADS:
            hid=f'HISTORY_{scenario}_{scale}'; print(hid,flush=True)
            store,events,ledger,meta,stages=ingest_history(scenario,scale)
            meta['history_id']=hid; manifest.append(meta); ledger_all.extend(ledger)
            for k,vs in stages.items():
                timings[k].extend(t for t,n in vs)
                perf_workloads.extend(dict(history_id=hid,stage=k,seconds=t,events=n,events_per_second=n/t) for t,n in vs)
            start=perf_counter(); run=timed('routing',lambda:route(events,load_rules(),store,policy=ROUTING_POLICY)); routing_time=perf_counter()-start
            perf_workloads.append(dict(history_id=hid,stage='routing',seconds=routing_time,events=len(events),events_per_second=len(events)/routing_time))
            graph=timed('graph_build',lambda:build(events,run.candidates,store=store))
            cases=timed('case_grouping',lambda:build_cases(graph)); qualities[hid]=quality(cases,ledger)
            index=timed('context_index',lambda:ContextIndex(graph)); by_id={e.event_id:e for e in events}
            relevant_ids={r['event_id'] for r in ledger if not r['benign_background']}
            raw_bytes=sum(e.raw_reference.byte_length for e in events)
            normalized_bytes=len(canonical([e.model_dump(mode='json') for e in events]))
            # Every case is evaluated for context; expensive generalized claim validation is
            # measured separately on all episode-intersecting cases, never extrapolated.
            selected_cases=[]
            for case in cases:
                local=graph.model_copy(update={'events':tuple(by_id[i] for i in case.member_event_ids)})
                hs=derive(local,case)
                entries=timed('context_ranking',lambda:index.retrieve(case,hs,Budget()))
                base=dict(history_id=hid,case_id=case.case_id)
                for budget in (5,10,20,40):
                    selected,deferred=selection(entries,budget)
                    compact_context=[dict(event_id=e.event_id,reasons=e.retrieval_reasons,nonmembership=e.nonmembership_reasons) for e in entries if e.event_id in selected]
                    view_bytes=len(canonical(dict(core=case.member_event_ids,context=compact_context,deferred_count=len(deferred))))
                    budgets.append(dict(**base,budget=budget,**contextual(case,entries,ledger,selected),rendered_case_bytes=view_bytes,
                        serialized_bytes=len(canonical(compact_context)),token_count=None,token_note='No tokenizer invoked; bytes are exact, tokens unmeasured',
                        relevance_reasons=dict(Counter(r for e in entries if e.event_id in selected for r in e.retrieval_reasons)),
                        nonmembership_reasons=dict(Counter(r for e in entries if e.event_id in selected for r in e.nonmembership_reasons))))
                for ablation in ABLATIONS:
                    chosen,_=selection(entries,20,ablation)
                    ablations.append(dict(**base,ablation=ablation,**contextual(case,entries,ledger,chosen)))
                chosen,deferred=selection(entries,20)
                core_bytes=len(canonical(case.member_event_ids)); context_bytes=len(canonical(chosen))
                disclosures.append(dict(**base,total_source_record_bytes=raw_bytes,core_view_bytes=core_bytes,context_view_bytes=context_bytes,
                    full_normalized_bytes=normalized_bytes,raw_bytes=raw_bytes,percentage_initially_shown=100*(core_bytes+context_bytes)/raw_bytes,
                    percentage_addressable=100,initial_view_definition='core/context reference lists; detailed analyst rendering measured separately'))
                if set(case.member_event_ids)&relevant_ids: selected_cases.append(case)
            for case in selected_cases:
                hs=derive(graph,case)
                env,suggestions,claims,validation=timed('investigation',lambda:investigate(graph,case,hs,store))
                assert validation['evidentially_valid']
                expected,_=selection(env.entries,env.budget.maximum_events)
                assert list(env.contextual_event_ids)==expected
                broker=EvidenceBroker(graph,case,env,store,raw_permitted=True)
                for budget in (5,10,20,40):
                    chosen,deferred=selection(env.entries,budget)
                    targets=deferred[:1] or list(case.member_event_ids[:1])
                    start=perf_counter()
                    for eid in targets: assert broker.retrieve('event_id',eid,level=5).state in ('AVAILABLE','AVAILABLE_CONTEXT_ONLY')
                    latency=(perf_counter()-start)/len(targets); timings['evidence_broker_lookup'].append(latency)
                    next(r for r in reversed(budgets) if r['case_id']==case.case_id and r['budget']==budget)['retrieval_latency_seconds']=latency
                stresses.extend(dict(history_id=hid,case_id=case.case_id,**x) for x in stress(store,graph,case,hs,env,claims))
                for s in suggestions:
                    nexts.append(dict(history_id=hid,case_id=case.case_id,event_index=len(events),**next_judgment(s,case,ledger,by_id,len(events))))
                full_view=render(graph,case,hs,env,suggestions)
                row=dict(case=case.model_dump(mode='json'),envelope=env.model_dump(mode='json'),hypotheses=[h.model_dump(mode='json') for h in hs],
                    claims=claims.model_dump(mode='json'),next_evidence=[s.model_dump(mode='json') for s in suggestions],snapshot_id=graph.snapshot.snapshot_id)
                d=next(x for x in reversed(disclosures) if x['case_id']==case.case_id)
                d.update(full_analyst_view_bytes=len(full_view.encode()),collapsed_analyst_view_bytes=len(canonical(compact(row,5))))
            # Replay complete prefixes at fixed batch boundaries; original source offsets and
            # ingest times are retained. Candidate routing is rebuilt for each prefix.
            prior_cases=[]; replay_rows=[]
            for stop in sorted(set([1, max(2,len(relevant_ids)//2),len(relevant_ids),len(events)])):
                prefix=events[:stop]
                rr=route(prefix,load_rules(),store,policy=ROUTING_POLICY) if stop!=len(events) else run
                gg=timed('graph_update_full_rebuild',lambda:build(prefix,rr.candidates,store=store)) if stop!=len(events) else graph
                cc=timed('replay_grouping',lambda:build_cases(gg)) if stop!=len(events) else cases
                digest_members=hashlib.sha256(canonical(sorted(sorted(c.member_event_ids) for c in cc))).hexdigest()
                repeat=build(prefix,rr.candidates,store=store)
                assert repeat==gg
                assert build_cases(repeat)==cc
                merges=sum(sum(bool(set(c.member_event_ids)&set(p.member_event_ids)) for p in prior_cases)>1 for c in cc)
                splits=sum(sum(bool(set(c.member_event_ids)&set(p.member_event_ids)) for c in cc)>1 for p in prior_cases)
                evol=[]
                for c in cc:
                    if not set(c.member_event_ids)&relevant_ids: continue
                    hh=derive(gg,c); ee=select(gg,c,hh)
                    from evidence_first_soc.investigation.reasoning import next_evidence
                    ss=next_evidence(gg,c,hh,ee,EvidenceBroker(gg,c,ee,store))
                    evol.append(dict(case_id=c.case_id,core=c.member_event_ids,context=ee.contextual_event_ids,
                        hypotheses=[dict(type=h.hypothesis_type,status=h.status,missing=h.missing_expected_evidence) for h in hh],
                        next_evidence=[s.evidence_category for s in ss]))
                    if stop!=len(events):
                        nexts.extend(dict(history_id=hid,case_id=c.case_id,event_index=stop,**next_judgment(s,c,ledger,by_id,stop)) for s in ss)
                replay_rows.append(dict(event_index=stop,snapshot_id=gg.snapshot.snapshot_id,case_count=len(cc),membership_sha256=digest_members,merges=merges,splits=splits,evolution=evol,exact_replay=True))
                prior_cases=cc
            # Archive real complete small snapshots: first episode event and complete episode
            # prefix (all generated relevant events); benchmark full-history grouping above.
            archive=Archive(store)
            for stop in sorted(set([1,len(relevant_ids)])):
                gg=build(events[:stop],store=store); cc=build_cases(gg)
                if not any(s['event_index']==stop for s in archive.snapshots()):
                    archive.capture(gg,cc,event_index=stop,timestamp=(NOW.replace(hour=0,minute=0,second=stop)).isoformat())
            snapshots=archive.snapshots()
            trace_count=0; reverse_count=0
            for s in snapshots:
                for c in s['cases']:
                    for node in c['claims']['nodes']:
                        if node['node_type']=='CLAIM':
                            traces=timed('claim_trace',lambda:archive.trace(node['node_id'])); assert all(x['raw_verified'] for t in traces for x in t['evidence']); trace_count+=1
                    for ref in c['case']['provenance']:
                        assert archive.reverse(ref['raw_record_id']); reverse_count+=1
            replays.append(dict(history_id=hid,batches=replay_rows,archived_prefix_event_indexes=[s['event_index'] for s in snapshots],claim_traces=trace_count,reverse_traces=reverse_count))
            assert all(store.verify(e.raw_reference.raw_record_id) for e in events)
            print('  complete',len(events),'events',len(cases),'cases',flush=True)
        assert network.call_count==network_ex.call_count==0
    def summary(values):
        v=sorted(values); return dict(observations=len(v),p50_seconds=v[len(v)//2],p95_seconds=v[min(len(v)-1,int(.95*len(v)))],max_seconds=max(v))
    write('history_generation_manifest.json',dict(routing_max_events=ROUTING_POLICY.max_events,seed=SEED,templates=TEMPLATES,histories=manifest,workload_note='A-J at SMALL; B at MEDIUM; H at LARGE_FIXTURE; scale effects confounded with scenario outside SMALL',generation_command='.venv/bin/python scripts/validate_phase6.py'))
    write('ground_truth_ledger.json',ledger_all)
    write('case_quality_results.json',dict(scope='synthetic engineering episodes only',histories=qualities))
    write('context_budget_results.json',dict(per_category_cap=10,budgets=[5,10,20,40],cases=budgets))
    write('context_ablation_results.json',dict(ablations=ABLATIONS,note='Rank-only ablations preserve candidate discovery and core policy. Shared entity removal is scoped-identity score only; literal shared-entity discovery remains.',cases=ablations))
    write('next_evidence_results.json',dict(counts=dict(Counter(x['classification'] for x in nexts)),suggestions=nexts,scope='all episode-intersecting cases at replay boundaries; background-only suggestions not adjudicated'))
    write('progressive_disclosure_results.json',dict(cases=disclosures,note='Reference-list display ratios can exceed 100% for tiny records; no compression-security claim. Full/compact analyst views measured for episode cases.'))
    write('performance_results.json',dict(stages={k:summary(v) for k,v in timings.items()},workloads=perf_workloads,
        peak_process_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,limitations='single process; warm filesystem; raw ingest includes durable per-record files, not DuckDB save_event; no concurrent writer benchmark; latency observations correlated; p95 descriptive, not service guarantee'))
    write('history_replay_results.json',dict(histories=replays,batch_semantics='event indexes are ingestion order, not cross-clock temporal ordering; creation/context appearance interval-censored between batch endpoints',archive_scope='complete relevant episode prefixes; full-history grouping replay at all workloads'))
    write('validator_stress_results.json',dict(tests=stresses,passed=sum(x['passed'] for x in stresses),failed=sum(not x['passed'] for x in stresses)))
    hashes={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in OUT.iterdir() if p.is_file() and p.name!='integrity_manifest.json'}
    write('integrity_manifest.json',dict(starting_head=START,historical_tags=tags,historical_unchanged_sha256=frozen,artifact_sha256=hashes,
        ground_truth_isolated=True,all_raw_references_verified=len(ledger_all),replay_deterministic=True,provider_calls=0,network_connect_attempts=0,
        grouping_threshold=4,core_policy_changed=False,LOCAL_MODEL_DECISION='STOP_LOCAL_MODEL_LINE',FRONTIER_COMPARATOR='NOT_JUSTIFIED_YET'))
    from summarize_phase6 import main as summarize
    summarize()
    print(json.dumps(dict(histories=len(manifest),events=len(ledger_all),cases=sum(x['cases'] for x in qualities.values()),provider_calls=0)))

if __name__=='__main__': main()
