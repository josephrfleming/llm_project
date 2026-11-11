import cProfile,pstats,pickle,socket
from unittest.mock import patch
from phase8_profile import census
from phase8_baseline import write
from validate_phase6 import ROUTING_POLICY
from evidence_first_soc.storage import Store
from evidence_first_soc.routing.engine import route
from evidence_first_soc.routing.sigma import load_rules

def main():
    rows=[]
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
      for hid in ('HISTORY_A_SMALL','HISTORY_B_MEDIUM','HISTORY_H_LARGE_FIXTURE'):
        v=pickle.load(open('build/phase7/'+hid+'.pickle','rb')); events=v[0].events
        row=census(events,ROUTING_POLICY.window_seconds); row['history']=hid
        p=cProfile.Profile(); p.enable(); route(events,load_rules(),Store(v[3]),policy=ROUTING_POLICY); p.disable()
        rows_stats=[]
        for (file,line,fn),(cc,nc,tt,ct,callers) in pstats.Stats(p).stats.items():
            if 'evidence_first_soc' in file: rows_stats.append(dict(file=file,line=line,function=fn,calls=nc,self_seconds=tt,cumulative_seconds=ct))
        row['cprofile']=sorted(rows_stats,key=lambda x:-x['cumulative_seconds'])[:35]
        row['relation_construction_seconds']=sum(x['self_seconds'] for x in rows_stats if x['function']=='correlate')
        row['candidate_assembly_seconds']=sum(x['self_seconds'] for x in rows_stats if x['function']=='route')
        row['timing_note']='cProfile self times include loop bookkeeping; relation construction also spends time in Pydantic model validation. Census microtimings separately isolate pair/field/time/entity work. Instrumented runs may overlap baseline jobs and are not benchmark samples.'
        rows.append(row);write('legacy_profile.json',rows); print(hid,flush=True)
if __name__=='__main__': main()
