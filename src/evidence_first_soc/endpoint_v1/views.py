"""SQLite sidecar process views; never an incident membership engine."""
import hashlib
import sqlite3
import time
from .adapter import Observation, canonical, identity, trace_raw

RELATIONS={'process_view':frozenset({'TRACEE_REPORTED_PARENT'}),'incident_membership':frozenset()}

def require_relation(consumer,relation):
    if relation not in RELATIONS.get(consumer,()): raise ValueError('endpoint relation not allowed for consumer')

class ProcessIndex:
    def __init__(self,path):
        self.db=sqlite3.connect(path)
        self.db.executescript('''CREATE TABLE IF NOT EXISTS records(id TEXT PRIMARY KEY, process TEXT,
            parent TEXT, ts INTEGER, operation TEXT, body TEXT);
            CREATE INDEX IF NOT EXISTS proc_time ON records(process,ts,id);
            CREATE INDEX IF NOT EXISTS parent_time ON records(parent,ts,process);
            CREATE INDEX IF NOT EXISTS operations ON records(operation);
            CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT);
            CREATE TABLE IF NOT EXISTS physical(id TEXT PRIMARY KEY,position INTEGER,chunk INTEGER);''')
        self.deadline=time.monotonic()+1200
        self.db.set_progress_handler(lambda:int(time.monotonic()>self.deadline),1000)

    def close(self): self.db.close()

    def ingest(self,observations,*,chunk=10,max_records=100000,wall_seconds=1200):
        if not 1<=chunk<=1000 or not 1<=max_records<=100000 or not 0<wall_seconds<=1200: raise ValueError('ingest budget')
        if self.db.execute('select count(*) from records').fetchone()[0]: raise ValueError('index is write-once')
        self.deadline=time.monotonic()+wall_seconds; n=0;chunks=0; batch=[];batch_bytes=0
        def flush():
            self.db.executemany('insert into records values(?,?,?,?,?,?)', [r for r,_ in batch])
            self.db.executemany('insert into physical values(?,?,?)', [p for _,p in batch])
            batch.clear()
        try:
            with self.db:
                for o in observations:
                    if n>=max_records or time.monotonic()>self.deadline: raise ValueError('ingest resource budget exceeded')
                    body=o.model_dump_json()
                    size=len(body.encode())
                    if size>4*1024*1024:raise ValueError('normalized record byte budget exceeded')
                    if batch and batch_bytes+size>8*1024*1024:
                        flush();chunks+=1;batch_bytes=0
                    parent=o.parent_ref if o.category=='SYSTEM_EVENT' and o.disposition not in ('MALFORMED','UNSUPPORTED') else None
                    batch.append(((o.source_record_id,o.process_ref,parent,o.timestamp_ns,o.operation_id,body),(o.source_record_id,n,chunks)))
                    n+=1;batch_bytes+=size
                    if len(batch)==chunk: flush();chunks+=1;batch_bytes=0
                if batch:flush();chunks+=1
                h=hashlib.sha256()
                for (body,) in self.db.execute('select body from records order by id'):h.update(body.encode()+b'\n')
                self.db.execute('insert into metadata values(?,?)',('snapshot',h.hexdigest()))
                self.db.execute('insert into metadata values(?,?)',('ingest',canonical(dict(records=n,chunks_processed=chunks,chunk_size=chunk))))
        except BaseException:
            self.db.rollback();raise
        return dict(records=n,chunks_processed=chunks,chunk_size=chunk,snapshot=h.hexdigest())

    def get(self,rid):
        row=self.db.execute('select body from records where id=?',(rid,)).fetchone()
        if row is None:raise ValueError('unknown source record')
        return Observation.model_validate_json(row[0])

    def raw(self,rid,root):return trace_raw(self.get(rid),root)

    def identity_status(self,proc):
        # A 32-bit source entity ID can collide. Reject observed contradictory leader lifetimes.
        rows=self.db.execute('''select distinct json_extract(body,'$.original_fields.threadStartTime')
            from records where process=? and json_extract(body,'$.original_fields.hostThreadId')=
            json_extract(body,'$.original_fields.hostProcessId') and
            json_extract(body,'$.original_fields.threadStartTime') is not null limit 2''',(proc,)).fetchall()
        return 'CONFLICTING' if len(rows)>1 else 'SOURCE_HASH_SCOPED_COLLISION_POSSIBLE'

    def view(self,proc,*,start_ns,end_ns,ancestors=1,descendants=1,max_processes=16,limit=20,cursor=None):
        if (type(start_ns) is not int or type(end_ns) is not int or not 0<=end_ns-start_ns<=3600*10**9 or
            not 0<=ancestors<=4 or not 0<=descendants<=4 or not 1<=max_processes<=64 or not 1<=limit<=100):
            raise ValueError('process view budget')
        self.deadline=time.monotonic()+10
        row=self.db.execute("select value from metadata where key='snapshot'").fetchone()
        if row is None:raise ValueError('unsealed index')
        snapshot=row[0]
        if not self.db.execute('select 1 from records where process=? limit 1',(proc,)).fetchone():raise ValueError('unknown process')
        require_relation('process_view','TRACEE_REPORTED_PARENT')
        selected={proc};deferred=[]
        for direction,depth in [('ancestors',ancestors),('descendants',descendants)]:
            frontier=[proc]
            for level in range(depth+1):
                next_frontier=[]
                for ref in sorted(frontier):
                    column,where=('parent','process') if direction=='ancestors' else ('process','parent')
                    query=f'select distinct {column} from records where {where}=? and ts between ? and ? and {column} is not null order by {column}'
                    args=(ref,start_ns,end_ns)
                    # Return a bounded prefix plus a count and retrieval recipe for deferred refs.
                    relatives=[x[0] for x in self.db.execute(query+' limit 65',args)]
                    omitted=[]
                    for related in relatives:
                        if related in selected:continue
                        if level==depth or len(selected)>=max_processes:omitted.append(related)
                        else:selected.add(related);next_frontier.append(related)
                    if omitted or len(relatives)==65:
                        total=self.db.execute('select count(*) from ('+query+')',args).fetchone()[0]
                        deferred.append(dict(from_process=ref,direction=direction,reason='DEPTH_OR_PROCESS_BUDGET',
                            reference_prefix=omitted[:64],direct_relation_count=total,
                            continuation='build a separately bounded view for a deferred reference; source parent refs may lack observations'))
                frontier=next_frontier
        refs=sorted(selected);params=','.join('?' for _ in refs)
        query=f'select id,body from records where process in ({params}) and ts between ? and ?'
        args=refs+[start_ns,end_ns]
        total=self.db.execute('select count(*) from ('+query+')',args).fetchone()[0]
        binding=identity('view_page',snapshot,proc,start_ns,end_ns,ancestors,descendants,max_processes,limit)
        offset=0
        if cursor is not None:
            if not isinstance(cursor,dict) or cursor.get('binding')!=binding or type(cursor.get('offset')) is not int or not 0<=cursor['offset']<=total:
                raise ValueError('cursor scope/snapshot mismatch')
            offset=cursor['offset']
        rows=self.db.execute(query+' order by ts,id limit ? offset ?',args+[limit,offset]).fetchall()
        observations=[Observation.model_validate_json(body) for _,body in rows]
        excluded=self.db.execute(f'select count(*) from records where process in ({params}) and (ts is null or ts<? or ts>?)',args).fetchone()[0]
        omitted_ids=[r[0] for r in self.db.execute(f'select id from records where process in ({params}) and (ts is null or ts<? or ts>?) order by id limit 100',args)]
        conflicts=[]
        for op in sorted({o.operation_id for o in observations}):
            values={x[0] for x in self.db.execute("select distinct json_extract(body,'$.outcome') from records where operation=?",(op,))}
            if 'SUCCESS' in values and 'FAILURE' in values:conflicts.append(op)
        return dict(kind='PROCESS_EVIDENCE_VIEW',version='endpoint-process-view/1.0.0',snapshot=snapshot,
            process_ref=proc,identity_status=self.identity_status(proc),process_context=refs,
            relation_allowlist=['TRACEE_REPORTED_PARENT'],incident_membership=[],
            observations=[o.model_dump(mode='json') for o in observations],
            requested_operations=[dict(source_record_id=o.source_record_id,operation=o.operation,stage=o.stage,request_basis='explicit request hook/entry' if o.stage=='REQUEST_OBSERVED' else 'arguments retained in outcome observation') for o in observations if o.operation in ('exec','open','read','write','connect') and o.category=='SYSTEM_EVENT' and o.disposition not in ('MALFORMED','UNSUPPORTED')],
            observed_outcomes=[o.source_record_id for o in observations if o.outcome not in ('UNAVAILABLE',)],
            conflicting_operation_ids=conflicts,
            uncertainty=sorted({u for o in observations for u in o.uncertainty}|{'COLLECTION_COMPLETENESS_NOT_ESTABLISHED'}),
            pagination=dict(total_in_scope=total,returned=len(rows),deferred_observations=max(0,total-offset-len(rows)),
                cursor=dict(binding=binding,offset=offset+len(rows)) if offset+len(rows)<total else None),
            omitted=dict(outside_time_or_missing_time=excluded,source_record_prefix=omitted_ids,prefix_truncated=excluded>len(omitted_ids),reason='TIME_BOUND_OR_MISSING_TIMESTAMP',
                retrieval='widen or shift a bounded time query; use raw source drill-down for missing timestamps'),
            deferred_process_references=deferred,
            bounds=dict(start_ns=start_ns,end_ns=end_ns,ancestors=ancestors,descendants=descendants,max_processes=max_processes,page_limit=limit),
            epistemic_limit='source process context, not an alert, incident, authorization or causal attribution')
