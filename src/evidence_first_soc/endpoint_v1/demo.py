"""Offline, project-authored synthetic demonstration. Never invokes a collector.

Usage: python -m evidence_first_soc.endpoint_v1.demo --output <new-local-directory>
"""
import argparse
import json
import os
from pathlib import Path
import resource
import time
from .adapter import Scope, read_records, trace_raw
from .views import ProcessIndex


def run(output):
    start=time.monotonic();os.umask(0o077);output=Path(output);output.mkdir(parents=True,exist_ok=False)
    names=('execve','sched_process_exec','openat','write')
    argsets=( [('pathname','string','/synthetic/tool')], [('pathname','string','/synthetic/tool')],
        [('dirfd','int32',-100),('pathname','string','/synthetic/file'),('flags','int32',0),('mode','uint16',0)],
        [('fd','int32',3),('count','uint64',10)])
    path=output/'synthetic-endpoint.jsonl'
    with path.open('w') as f:
        for i in range(23):
            args=[dict(name=k,type=t,value=v) for k,t,v in argsets[i%4]]
            f.write(json.dumps(dict(timestamp=1700000000000000000+i,threadStartTime=1699999999000000000,
                hostProcessId=100,hostThreadId=100,processId=100,threadId=100,processEntityId=101,threadEntityId=101,
                hostParentProcessId=1,parentEntityId=99,pidNamespace=8,mountNamespace=7,
                eventName=names[i%4],args=args,argsNum=len(args),returnValue=(0,0,3,-28)[i%4]))+'\n')
    scope=Scope(host='synthetic',boot='synthetic',collector='tracee-v0.24.1-synthetic',sensor='synthetic',capture='demo')
    stages={}
    def timed(key,call):
        t=time.monotonic();value=call()
        rss=int(next(x.split()[1] for x in Path('/proc/self/status').read_text().splitlines() if x.startswith('VmRSS:')))/1024
        stages[key]=dict(elapsed_seconds=time.monotonic()-t,sampled_boundary_rss_mib=rss)
        return value
    obs=timed('source/read',lambda:list(read_records(path,scope)))
    from collections import Counter
    actual=dict(Counter(o.stage for o in obs))
    expected={'REQUEST_OBSERVED':6,'EXECUTION_OBSERVED':6,'OUTCOME_OBSERVED':11}
    if actual!=expected:raise ValueError('independent stage expectations disagree')
    configs=[];snapshots=[];views=[]
    for name,chunk,order in [('natural1',1,obs),('natural4',4,obs),('reverse7',7,list(reversed(obs))),('interleaved10',10,obs[::2]+obs[1::2])]:
        idx=ProcessIndex(output/(name+'.sqlite'))
        try:
            stats=timed(name+'/ingest',lambda:idx.ingest(iter(order),chunk=chunk))
            view=timed(name+'/view',lambda:idx.view(obs[0].process_ref,start_ns=1700000000000000000,end_ns=1700000000000000100,limit=100))
            stats['physical_chunk_count']=idx.db.execute('select count(distinct chunk) from physical').fetchone()[0]
            configs.append(dict(configuration=name,**stats));snapshots.append(stats['snapshot']);views.append(view)
        finally:idx.close()
    traced=timed('source/raw_trace',lambda:sum(bool(trace_raw(o,output)) for o in obs))
    if len(set(snapshots))!=1 or not all(v==views[0] for v in views):raise ValueError('partition/view mismatch')
    summary=dict(evidence_class='PROJECT_AUTHORED_SYNTHETIC_NOT_CAPTURED',records=23,
        expected_stage_counts=expected,observed_stage_counts=actual,raw_trace_success=traced,
        configurations=configs,semantic_snapshot_equivalence=True,process_view_equivalence=True,
        stages=stages,total_monotonic_elapsed_seconds=time.monotonic()-start,
        total_elapsed_scope='demo initialization, fixture write, normalization, all index/view runs and raw verification; excludes final summary serialization',
        process_lifetime_high_water_rss_mib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024,
        memory_semantics='OS process-lifetime high-water is separate from boundary VmRSS samples; sampled values may miss brief peaks',
        live_collection='NOT_TESTED',experimental_model_calls=0,new_capture_sessions=0)
    (output/'demo_summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    return summary

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',required=True)
    args=parser.parse_args();print(json.dumps(run(args.output),indent=2))
