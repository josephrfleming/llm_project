"""Isolated worker routing benchmarks. No benchmark timing includes diagnostics."""
import argparse, json, pickle, resource, socket, statistics, subprocess, sys
from pathlib import Path
from time import perf_counter,process_time
from unittest.mock import patch
from phase8_baseline import OUT,write
from validate_phase6 import ROUTING_POLICY
from evidence_first_soc.routing.engine import route as legacy,native_temporal
from evidence_first_soc.routing.sigma import load_rules
from evidence_first_soc.storage import Store

def worker(hid,mode,repeats,warmups):
    from evidence_first_soc.routing.indexed_engine import route as indexed
    from evidence_first_soc.routing.indexed import TemporalIndex
    values=pickle.loads(Path('build/phase8' if hid.startswith('PERFORMANCE') else 'build/phase7',hid+'.pickle').read_bytes()); events=values[0].events; store=Store(values[3]); rules=load_rules(); router=legacy if mode=='legacy' else indexed
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
        for _ in range(warmups): router(events,rules,store,policy=ROUTING_POLICY)
        samples=[]
        for i in range(repeats):
            t=perf_counter();cpu=process_time(); run=router(events,rules,store,policy=ROUTING_POLICY)
            samples.append(dict(wall_seconds=perf_counter()-t,cpu_seconds=process_time()-cpu))
        # Capture benchmark RSS before separate diagnostics, which can allocate additional objects.
        rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        diagnostics={}
        if mode=='optimized':
            indexed(events,rules,store,policy=ROUTING_POLICY,diagnostics=diagnostics)
        else:
            n=len(events); diagnostics=dict(candidate_pairs_generated=n*(n-1),predicate_evaluations=n*(n-1),index_lookups=0,
                pair_definition='two complete unordered pair scans; excludes repeated-executable membership visits',relations_emitted=len({s.signal_id for c in run.candidates for s in c.temporal_relationships}))
        vals=sorted(x['wall_seconds'] for x in samples)
        result=dict(history=hid,events=len(events),implementation=mode,warmups=warmups,samples=samples,p50_seconds=statistics.median(vals),p95_seconds=vals[min(len(vals)-1,int(.95*len(vals)))] if len(vals)>=3 else None,max_seconds=max(vals),peak_rss_kib=rss,events_per_second=len(events)/statistics.median(vals),diagnostics=diagnostics)
        print(json.dumps(result))

def main():
    p=argparse.ArgumentParser();p.add_argument('--worker',nargs=2);p.add_argument('--repeats',type=int,default=3);p.add_argument('--warmups',type=int,default=1);p.add_argument('--larger',action='store_true');a=p.parse_args()
    if a.worker: return worker(*a.worker,a.repeats,a.warmups)
    rows=[]
    for hid in (('PERFORMANCE_10000',) if a.larger else ('HISTORY_A_SMALL','HISTORY_B_MEDIUM','HISTORY_H_LARGE_FIXTURE')):
      pair={}
      for mode in ('legacy','optimized'):
        output=subprocess.check_output([sys.executable,__file__,'--worker',hid,mode,'--repeats',str(a.repeats),'--warmups',str(a.warmups)])
        row=json.loads(output);rows.append(row);pair[mode]=row['p50_seconds'];print(hid,mode,row['p50_seconds'],flush=True)
        write('larger_performance_results.json' if a.larger else 'performance_results.json',dict(rows=rows,repetitions=a.repeats,limitations='Separate processes per fixture/implementation. Warm-up and repetition counts recorded per row. Minimum fixture suite uses one warm-up and three repetitions; optional 10k uses one cold observation per implementation. Warm filesystem. RSS is process high-water including identical input graph pickle, store/rules, warm-up, and routing, excluding later diagnostics. p95 of three samples equals max and is descriptive, not a tail-latency estimate.',PROVIDER_CALLS=0))
      print('speedup',pair['legacy']/pair['optimized'],flush=True)
if __name__=='__main__': main()
