"""Historical CLI integration, bounded pages and collapsed investigation views."""
import json
from .navigation import Archive, page


def add_commands(commands):
    subs=next(a for a in commands.choices['case']._actions if isinstance(getattr(a,'choices',None),dict))
    for name in ('history','diff','context','events','claims','raw-references'):
        p=subs.add_parser(name); p.add_argument('case_id')
        if name=='diff':
            p.add_argument('--from',dest='from_revision',type=int,required=True); p.add_argument('--to',dest='to_revision',type=int,required=True)
        else:
            p.add_argument('--cursor'); p.add_argument('--limit',type=int,default=20)
            p.add_argument('--revision',type=int); p.add_argument('--snapshot-id'); p.add_argument('--at')
    for name in ('show','investigate'):
        p=subs.choices[name]; p.add_argument('--revision',type=int); p.add_argument('--snapshot-id'); p.add_argument('--at')
        p.add_argument('--previous',action='store_true'); p.add_argument('--next',action='store_true')
        if name=='investigate': p.add_argument('--limit',type=int,default=20)
    p=subs.choices['list']; p.add_argument('--cursor'); p.add_argument('--limit',type=int); p.add_argument('--snapshot-id')
    for command, action, ident in [('claim','trace','claim_id'),('event','history','event_id'),('raw','verify','raw_record_id'),('raw','references','raw_record_id')]:
        if command not in commands.choices:
            ps=commands.add_parser(command).add_subparsers(dest=command+'_command',required=True)
        else: ps=next(a for a in commands.choices[command]._actions if isinstance(getattr(a,'choices',None),dict))
        p=ps.add_parser(action); p.add_argument(ident); p.add_argument('--cursor'); p.add_argument('--limit',type=int,default=20)
    p=commands.add_parser('history').add_subparsers(dest='history_command',required=True).add_parser('capture')
    p.add_argument('--event-index',type=int,required=True); p.add_argument('--timestamp',required=True)


def handles(a, store):
    if a.command in ('history','claim','event','raw'): return True
    if a.command!='case': return False
    if a.case_command in ('history','diff','context','events','claims','raw-references'): return True
    if a.case_command=='list': return a.limit is not None or a.cursor is not None or a.snapshot_id is not None
    if a.case_command in ('show','investigate'):
        if a.revision is not None or a.snapshot_id is not None or a.at is not None or a.previous or a.next: return True
        if a.case_command=='investigate':
            from evidence_first_soc.temporal_graph.artifacts import load
            from evidence_first_soc.temporal_graph.cases import replay
            if (store.root/'graphs/current.json').exists():
                g,j=load(store); cases,_=replay(j)
                return a.case_id in cases and len(cases[a.case_id].member_event_ids)>20
            return (store.root/'history').exists()
        return False
    return False


def compact(row, limit=20):
    c=row['case']; e=row['envelope']
    binding=[c['case_id'],c['case_revision'],row['snapshot_id']]
    return dict(case_id=c['case_id'],revision=c['case_revision'],snapshot_id=row['snapshot_id'],
        counts=dict(core=len(c['member_event_ids']),context=len(e['contextual_event_ids']),deferred=len(e['deferred_event_ids']),hypotheses=len(row['hypotheses']),claims=len(row['claims']['nodes'])),
        core=page(c['member_event_ids'],binding=binding+['events'],limit=limit),
        context=page([x for x in e['entries'] if x['event_id'] in e['contextual_event_ids']],binding=binding+['context'],limit=limit),
        hypotheses=[dict(hypothesis_id=h['hypothesis_id'],type=h['hypothesis_type'],status=h['status'],missing=h['missing_expected_evidence'],contradictions=len(h['contradicted_by'])) for h in row['hypotheses']],
        next_evidence=[dict(category=s['evidence_category'],state=s['availability_status']) for s in row['next_evidence']],
        details='case events/context/claims/raw-references; claim trace; raw references', policy=c['grouping_algorithm_version'])


def dispatch(a, store):
    archive=Archive(store)
    if a.command=='history':
        from evidence_first_soc.temporal_graph.artifacts import load,verify
        from evidence_first_soc.temporal_graph.cases import replay
        g,j=load(store); verify(store,g,j)
        result=archive.capture(g,tuple(replay(j)[0].values()),event_index=a.event_index,timestamp=a.timestamp)
        result={k:v for k,v in result.items() if k!='cases'}
    elif a.command in ('claim','event','raw'):
        if a.command=='raw' and a.raw_command=='verify':
            valid=store.verify(a.raw_record_id)
            print(json.dumps(dict(raw_record_id=a.raw_record_id,valid=valid))); return 0 if valid else 1
        rows=archive.trace(a.claim_id) if a.command=='claim' else archive.event_history(a.event_id) if a.command=='event' else archive.reverse(a.raw_record_id)
        result=page(rows,binding=[a.command,vars(a).get(a.command+'_id',vars(a).get('raw_record_id'))],cursor=a.cursor,limit=a.limit)
    elif a.case_command=='list':
        snapshots=archive.snapshots()
        if a.snapshot_id is None and (store.root/'graphs/current.json').exists(): snapshots=[]
        if a.snapshot_id: snapshots=[s for s in snapshots if s['snapshot_id']==a.snapshot_id]
        if snapshots:
            s=snapshots[-1]; rows=[dict(case_id=c['case']['case_id'],revision=c['case']['case_revision'],core_count=len(c['case']['member_event_ids'])) for c in s['cases']]; binding=s['snapshot_id']
        elif a.snapshot_id: raise ValueError('snapshot not found')
        else:
            from evidence_first_soc.temporal_graph.artifacts import load
            from evidence_first_soc.temporal_graph.cases import replay
            g,j=load(store); rows=[c.model_dump(mode='json') for c in sorted(replay(j)[0].values(),key=lambda c:c.case_id)]; binding=g.snapshot.snapshot_id
        result=page(rows,binding=[binding,'cases'],cursor=a.cursor,limit=a.limit or 20)
    elif a.case_command=='diff': result=archive.diff(a.case_id,a.from_revision,a.to_revision)
    elif a.case_command=='history': result=page(archive.history(a.case_id),binding=[a.case_id,'history'],cursor=a.cursor,limit=a.limit)
    else:
        if a.revision is None and a.snapshot_id is None and a.at is None and not getattr(a,'previous',False) and not getattr(a,'next',False) and (store.root/'graphs/current.json').exists():
            from evidence_first_soc.temporal_graph.artifacts import load
            from evidence_first_soc.temporal_graph.cases import replay
            from evidence_first_soc.claim_validation.pipeline import investigate
            g,j=load(store); cases,hs=replay(j)
            if a.case_id not in cases: raise ValueError('case not found in current snapshot')
            c=cases[a.case_id]; hh=tuple(sorted((h for h in hs.values() if h.case_id==c.case_id and h.case_revision==c.case_revision),key=lambda h:h.hypothesis_id))
            if a.case_command=='events':
                result=page(c.member_event_ids,binding=[c.case_id,c.case_revision,g.snapshot.snapshot_id,'events'],cursor=a.cursor,limit=a.limit)
                print(json.dumps(result,sort_keys=True,indent=2)); return 0
            env,ss,cg,_=investigate(g,c,hh,store)
            row=dict(case=c.model_dump(mode='json'),envelope=env.model_dump(mode='json'),hypotheses=[h.model_dump(mode='json') for h in hh],claims=cg.model_dump(mode='json'),next_evidence=[s.model_dump(mode='json') for s in ss],snapshot_id=g.snapshot.snapshot_id)
        else:
            row=archive.show(a.case_id,a.revision,a.snapshot_id,a.at)
        if getattr(a,'previous',False) and getattr(a,'next',False): raise ValueError('choose previous or next')
        if getattr(a,'previous',False) or getattr(a,'next',False): row=archive.adjacent(a.case_id,row['case']['case_revision'],1 if a.next else -1)
        if a.case_command=='show': result=row
        elif a.case_command=='investigate': result=compact(row,a.limit)
        else:
            rows=row['case']['member_event_ids'] if a.case_command=='events' else row['envelope']['entries'] if a.case_command=='context' else row['claims']['nodes']+row['claims']['edges'] if a.case_command=='claims' else row['envelope']['provenance']
            result=page(rows,binding=[a.case_id,row['case']['case_revision'],row['snapshot_id'],a.case_command],cursor=a.cursor,limit=a.limit)
    print(json.dumps(result,sort_keys=True,ensure_ascii=True,indent=2)); return 0
