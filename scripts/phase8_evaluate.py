"""Frozen implementation equivalence: development first, then held-out validation only."""
import json,pickle,socket,statistics
from unittest.mock import patch
from time import perf_counter
from phase8_baseline import *
from validate_phase7 import aggregate

def main():
    from evidence_first_soc.routing.indexed_engine import route as optimized
    from evidence_first_soc.routing.indexed import code_hash
    baseline=json.loads((OUT/'baseline_hashes.json').read_bytes())
    frozen=code_hash(); write('implementation_freeze.json',dict(code_sha256=frozen,baseline_sha256=sha((OUT/'baseline_hashes.json').read_bytes()),policy=POLICY,heldout_use='equivalence/performance only; no policy selection'))
    results=[]; quality_rows={}; stats=[]; case_sizes={'development':[],'heldout':[]}
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')) as net,patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')) as net2:
      for row in sorted(baseline['histories'],key=lambda r:(r['history'].startswith('HELDOUT'),r['history'])):
        assert code_hash()==frozen
        hid=row['history']; values=pickle.loads(Path('build/phase7',hid+'.pickle').read_bytes()); original=values[4] if len(values)==5 else values[0]; store=Store(values[3]); diagnostics={}
        t=perf_counter(); run=optimized(original.events,load_rules(),store,policy=ROUTING_POLICY,diagnostics=diagnostics); elapsed=perf_counter()-t
        data,graph,cases=sections(run,store)
        mismatches=[]
        for name,value in data.items():
            actual=sha(canonical(value)); expected=row['sections'][name]['semantic_sha256']
            if actual!=expected: mismatches.append(dict(section=name,expected=expected,actual=actual))
        q=metrics(graph,cases,values[2]); assert q==row['quality'],hid
        historical=Path('experiments/phase7/deterministic_correlation_redesign_v1')
        old=json.loads((historical/('heldout_results.json' if hid.startswith('HELDOUT') else 'development_policy_results.json')).read_bytes())
        if not hid.startswith('HELDOUT'): old=old[POLICY]
        assert q==old['histories'][hid],hid
        quality_rows[hid]=q
        case_sizes['heldout' if hid.startswith('HELDOUT') else 'development'].extend(len(c.member_event_ids) for c in cases)
        results.append(dict(history=hid,events=len(run.events),semantic_mismatches=mismatches,quality_identical=True,optimized_routing_seconds=elapsed,sections_compared=list(data)))
        stats.append(dict(history=hid,**diagnostics)); write('index_statistics.json',stats)
        write('equivalence_results.json',dict(SEMANTIC_MISMATCH_COUNT=sum(len(r['semantic_mismatches']) for r in results),histories=results,implementation_sha256=frozen,PROVIDER_CALLS=0))
        print(hid,elapsed,'mismatches',len(mismatches),flush=True)
        assert not mismatches,(hid,mismatches)
      assert net.call_count==net2.call_count==0
    groups={}
    for label,heldout in [('development',False),('heldout',True)]:
        rows=[r for h,r in quality_rows.items() if h.startswith('HELDOUT')==heldout]
        groups[label]=aggregate(rows)
        groups[label]['median_core_case_size']=statistics.median(case_sizes[label])
    write('quality_metric_reproduction.json',dict(histories=quality_rows,aggregates=groups,all_per_history_metrics_exact=True,policy=POLICY,PROVIDER_CALLS=0))
if __name__=='__main__': main()
