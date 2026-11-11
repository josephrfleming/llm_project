"""One logical native Zeek history with bounded physical state.

No endpoint execution identities are inferred. Contracts applicable to Zeek are
rejected until their global predicate semantics have a validated execution profile.
"""
from __future__ import annotations
import hashlib
import ipaddress
import json
import math
import resource
import time
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path
from evidence_first_soc.zeek_native.layer import SourceIndex, Observation, canonical, digest, identity
from evidence_first_soc.source_aware.rules import contracts, NATIVE_TYPES
from evidence_first_soc.routing.sigma import load_rules
from evidence_first_soc.routing.models import RoutingPolicy

VERSION = 'bounded-whole-history/1.0.0'
HARD = frozenset(('SAME_PROCESS', 'PROCESS_OPENED_CONNECTION', 'PROCESS_PARENT_OF'))
SOFT = {'TEMPORALLY_NEAR': ('TEMPORAL', 1), 'SAME_HOST': ('HOST', 2),
        'SHARED_USER': ('USER', 1), 'SHARED_DESTINATION': ('DESTINATION', 1),
        'SHARED_PROCESS_LINEAGE': ('PROCESS_LINEAGE', 4),
        'POSSIBLY_SAME_SESSION': ('AUTH_CONTEXT', 1), 'POSSIBLY_RELATED': ('HYPOTHESIS_REQUIREMENT', 1)}
SOURCE = frozenset(('REPORTED_ON_ZEEK_CONNECTION','ANALYZES_ZEEK_FILE','EXTRACTED_FROM_ZEEK_FILE',
                   'HTTP_REFERENCES_ZEEK_FILE','REPORTS_ZEEK_CERTIFICATE','TLS_REFERENCES_ZEEK_CERTIFICATE'))


class PerformanceLimit(RuntimeError):
    pass


class Budget:
    def __init__(self, rss_mib=2048, wall_seconds=1200):
        if not 0 < rss_mib <= 2048 or not 0 < wall_seconds <= 1200:
            raise ValueError('limits must be positive and cannot exceed laboratory guardrails')
        self.rss_mib, self.wall_seconds = rss_mib, wall_seconds
        self.start = time.monotonic()
        self.stage = 'startup'
        self.measurements = {}
        self.current_peak = 0
        self.stage_rss_peak = 0
        self.last_rss_sample = 0

    def check(self):
        # Linux ru_maxrss is KiB, not Python allocator accounting.
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
        self.current_peak = max(self.current_peak, peak)
        now=time.monotonic()
        if now-self.last_rss_sample>=0.02:
            current=next(int(line.split()[1])/1024 for line in Path('/proc/self/status').read_text().splitlines() if line.startswith('VmRSS:'))
            self.stage_rss_peak=max(self.stage_rss_peak,current)
            self.last_rss_sample=now
        if peak > self.rss_mib or time.monotonic() - self.start > self.wall_seconds:
            raise PerformanceLimit('PERFORMANCE_LIMIT')
        return peak

    @contextmanager
    def measure(self, stage):
        self.stage = stage
        start = time.monotonic()
        self.current_peak = 0
        self.stage_rss_peak = 0
        self.last_rss_sample = 0
        self.check()
        try:
            yield
            self.last_rss_sample=0
            self.check()
        finally:
            self.measurements[stage] = dict(seconds=time.monotonic()-start,
                process_high_water_rss_mib=self.current_peak,
                sampled_stage_peak_rss_mib=self.stage_rss_peak,
                stage_rss_sampling='VmRSS at stage boundaries and checks, throttled to 20 ms; brief intervening peaks may be missed',
                rss_semantics='process lifetime high-water at stage; stage peaks are non-additive')


def policy_binding():
    from evidence_first_soc.source_aware import rules
    from evidence_first_soc.zeek_native import layer, contract
    from evidence_first_soc.correlation import policies
    cs = contracts(load_rules())
    return digest(canonical(dict(version=VERSION, policy=RoutingPolicy().model_dump(),
        contracts={k:v.model_dump(mode='json') for k,v in cs.items()},
        dependencies={m.__name__:digest(Path(m.__file__).read_bytes()) for m in (rules,layer,contract,policies)},
        implementation=digest(Path(__file__).read_bytes()), external_rarity_history=[])).encode())


class Executor:
    def __init__(self, path, *, sources, policy_hash=None, budget=None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.budget = budget or Budget()
        self.budget.check()
        self.binding = dict(version=VERSION, sources=sources, policy=policy_hash or policy_binding())
        self.index = SourceIndex(self.path)
        self.db = self.index.db
        self.db.executescript('PRAGMA cache_size=-32768; PRAGMA temp_store=FILE; PRAGMA mmap_size=0;')
        self.db.execute('CREATE TABLE IF NOT EXISTS execution_checkpoint(key TEXT PRIMARY KEY,value TEXT)')
        old = self.db.execute("SELECT value FROM execution_checkpoint WHERE key='binding'").fetchone()
        if old and json.loads(old[0]) != self.binding:
            self.index.close()
            raise ValueError('checkpoint source/policy/implementation mismatch')
        self.db.execute("INSERT OR IGNORE INTO execution_checkpoint VALUES ('binding',?)", (canonical(self.binding),))
        self.db.commit()
        self._limited = False
        def progress():
            try: self.budget.check()
            except PerformanceLimit:
                self._limited = True
                return 1
            return 0
        self.db.set_progress_handler(progress, 20000)
        self.contracts = contracts(load_rules())
        self.policy = RoutingPolicy()

    def checkpoint(self, stage):
        self.budget.check()
        self.db.execute("INSERT OR REPLACE INTO execution_checkpoint VALUES ('stage',?)", (stage,))
        self.db.commit()

    def close(self):
        self.index.close()

    def ingest(self, observations, chunk=250):
        if not 1 <= chunk <= 1000: raise ValueError('chunk requires 1..1000')
        with self.budget.measure('custody_normalization_inventory'):
            self.db.execute("DELETE FROM execution_checkpoint WHERE key='final'")
            self.db.execute('CREATE TABLE IF NOT EXISTS physical(id TEXT PRIMARY KEY,position INTEGER,chunk INTEGER)')
            self.db.commit()
            batch=[]
            n=0
            for o in observations:
                self.budget.check()
                if o.raw.file_sha256 != self.binding['sources'].get(o.raw.source_file):
                    raise ValueError('observation does not bind checkpoint source hash')
                batch.append(o)
                n+=1
                if len(batch)==chunk:
                    self._insert(batch, n-len(batch), chunk)
                    batch=[]
            if batch: self._insert(batch,n-len(batch),chunk)
            self.snapshot=self.index.finish()
            self.checkpoint('SOURCE_COMPLETE')
        return n

    def _insert(self, batch, offset, chunk):
        self.index.add(batch)
        self.db.executemany('INSERT OR IGNORE INTO physical VALUES (?,?,?)',
            [(o.source_record_id,offset+i,(offset+i)//chunk) for i,o in enumerate(batch)])
        self.db.commit()

    def _schema(self):
        # Rebuild derivative tables after an interrupted stage. Never publish partial state.
        self.db.execute("DELETE FROM execution_checkpoint WHERE key='final'")
        for table in ('edges','inventory','nodes','graph_postings','global_counts','routing','applicability',
                      'pairs','membership','anchors','attempts','eligible','journal','case_final','case_revision'):
            self.db.execute('DROP TABLE IF EXISTS '+table)
        self.db.executescript('''
        CREATE TABLE inventory(id TEXT PRIMARY KEY REFERENCES records(id),type TEXT,disposition TEXT,
          clock TEXT,ts TEXT,sort_ts REAL,host TEXT,ipv6 INTEGER);
        CREATE TABLE nodes(id TEXT PRIMARY KEY,kind TEXT,body TEXT);
        CREATE TABLE edges(id TEXT PRIMARY KEY,a TEXT REFERENCES nodes(id),b TEXT REFERENCES nodes(id),
          relation TEXT,class TEXT,weight INTEGER,binding TEXT);
        CREATE INDEX edge_a ON edges(a,class); CREATE INDEX edge_b ON edges(b,class);
        CREATE TABLE graph_postings(kind TEXT,key TEXT,event TEXT,ts REAL,PRIMARY KEY(kind,key,event));
        CREATE INDEX posting_order ON graph_postings(kind,key,ts,event);
        CREATE TABLE global_counts(kind TEXT,key TEXT,n INTEGER,PRIMARY KEY(kind,key));
        CREATE TABLE routing(id TEXT PRIMARY KEY,state TEXT,priority INTEGER,body TEXT);
        CREATE TABLE applicability(event TEXT,rule TEXT,state TEXT,PRIMARY KEY(event,rule));
        CREATE TABLE pairs(a TEXT,b TEXT,PRIMARY KEY(a,b));
        CREATE TABLE membership(event TEXT PRIMARY KEY,root TEXT);
        CREATE INDEX membership_root ON membership(root);
        CREATE TABLE anchors(event TEXT PRIMARY KEY,root TEXT,size INTEGER);
        CREATE TABLE attempts(a TEXT,b TEXT,score INTEGER,failures TEXT,PRIMARY KEY(a,b));
        CREATE TABLE eligible(outside TEXT,anchor TEXT,a TEXT,b TEXT,PRIMARY KEY(a,b));
        CREATE TABLE journal(seq INTEGER PRIMARY KEY,previous TEXT,hash TEXT,body TEXT);
        CREATE TABLE case_final(id TEXT PRIMARY KEY,root TEXT,size INTEGER,revision INTEGER,state_hash TEXT);
        CREATE TABLE case_revision(root TEXT PRIMARY KEY,revision INTEGER,active INTEGER);
        ''')

    def node(self, nid, kind, body):
        text = canonical(body)
        self.db.execute('INSERT OR IGNORE INTO nodes VALUES (?,?,?)', (nid,kind,text))
        row=self.db.execute('SELECT kind,body FROM nodes WHERE id=?',(nid,)).fetchone()
        if row != (kind,text): raise ValueError('node identity conflict')

    def edge(self, a,b,relation,kind,weight=0,binding=None):
        if kind=='INCIDENT_HARD' and relation not in HARD: raise ValueError('hard relation not allowlisted')
        if kind=='SOFT' and relation not in SOFT: raise ValueError('soft relation not allowlisted')
        if kind=='SOURCE' and relation not in SOURCE: raise ValueError('source relation not allowlisted')
        if kind not in ('INCIDENT_HARD','SOFT','SOURCE','PROVENANCE','ENTITY'): raise ValueError('unknown relation class')
        if kind in ('INCIDENT_HARD','SOFT'):
            if a==b or any(not self.db.execute('SELECT 1 FROM inventory WHERE id=?',(i,)).fetchone() for i in (a,b)):
                raise ValueError('incident relation requires distinct admitted observation endpoints')
        bound=canonical(binding or [])
        eid=identity('whole_edge',VERSION,self.snapshot,a,b,relation,kind,bound)
        self.db.execute('INSERT OR IGNORE INTO edges VALUES (?,?,?,?,?,?,?)',(eid,a,b,relation,kind,weight,bound))
        return eid

    def build_global(self):
        with self.budget.measure('global_summary_graph_inventory'):
            self._schema()
            for rid,body in self.db.execute('SELECT id,body FROM records ORDER BY id'):
                self.budget.check()
                o=Observation.model_validate_json(body)
                if o.disposition=='UNSUPPORTED': continue
                clock=identity('clock',o.raw.scope.model_dump())
                ts=Decimal(o.timestamp_numeric) if o.timestamp_numeric is not None else None
                if ts is not None and (not ts.is_finite() or not math.isfinite(float(ts))):
                    raise ValueError('unsupported timestamp range')
                self.db.execute('INSERT INTO inventory VALUES (?,?,?,?,?,?,?,?)',(rid,o.observation_type,o.disposition,
                    clock,o.timestamp_numeric,float(ts) if ts is not None else None,None,sum(e.ip_version==6 for e in o.endpoints)))
                self.node(rid,'EVENT',{'source_record_id':rid,'type':o.observation_type})
                raw_id=identity('whole_raw',o.raw.model_dump())
                self.node(raw_id,'RAW_RECORD',o.raw.model_dump())
                sensor=identity('sensor',o.raw.scope.model_dump())
                self.node(sensor,'SENSOR',o.raw.scope.model_dump())
                self.edge(rid,raw_id,'DERIVED_FROM','PROVENANCE',binding=[rid])
                self.edge(rid,sensor,'EVENT_FROM_SENSOR','PROVENANCE',binding=[rid])
                for ep in o.endpoints:
                    self.node(ep.entity_id,'IP_ADDRESS',{'address':str(ipaddress.ip_address(ep.address)),'scope':o.raw.scope.model_dump()})
                    self.edge(rid,ep.entity_id,'SENSOR_REPORTED_ENDPOINT','ENTITY',binding=[rid,ep.role,ep.source_field,ep.address,ep.port])
                    if ep.role=='responder' and ts is not None:
                        key=identity('destination_posting',clock,int(ts//60),str(ipaddress.ip_address(ep.address)))
                        self.db.execute('INSERT OR IGNORE INTO graph_postings VALUES (?,?,?,?)',('destination_ip',key,rid,float(ts)))
                # Only actual DNS query fields have the historical DNS-domain contract.
                query=o.facts.get('query') if o.raw.family=='dns' else None
                if query and isinstance(query.value,str) and query.value:
                    domain=identity('domain',o.raw.scope.model_dump(),query.value.lower().rstrip('.'))
                    self.node(domain,'DOMAIN',{'scope':o.raw.scope.model_dump(),'domain':query.value.lower().rstrip('.')})
                    self.edge(rid,domain,'SENSOR_REPORTED_DOMAIN','ENTITY',binding=[rid,'query'])
                    self.db.execute('INSERT OR IGNORE INTO graph_postings VALUES (?,?,?,?)',('domain',domain,rid,float(ts) if ts is not None else None))
            for ref,kind,scope,value in self.db.execute('SELECT * FROM refs ORDER BY id'):
                self.node(ref,'ZEEK_CONNECTION_REFERENCE' if kind=='ZEEK_CONNECTION' else kind,
                          {'scope':json.loads(scope),'source_identifier':value})
            for rid,ref,relation,field,pos,defines in self.db.execute('SELECT * FROM links ORDER BY record_id,ref_id,relation,field,position'):
                if not self.db.execute('SELECT 1 FROM inventory WHERE id=?',(rid,)).fetchone(): continue
                self.edge(rid,ref,relation,'SOURCE',binding=[rid,field,pos,defines])
            self.db.execute('INSERT INTO global_counts SELECT kind,key,count(*) FROM graph_postings GROUP BY kind,key')
            self.db.execute("INSERT INTO global_counts VALUES ('external_rarity_history','explicit-empty',0)")
            self.checkpoint('GLOBAL_COMPLETE')

    def route(self):
        with self.budget.measure('routing'):
            for rid,body in self.db.execute('SELECT records.id,body FROM records JOIN inventory ON records.id=inventory.id ORDER BY records.id'):
                self.budget.check()
                o=Observation.model_validate_json(body)
                kind=NATIVE_TYPES[o.observation_type]
                for rule,c in sorted(self.contracts.items()):
                    if c.status!='SUPPORTED': state=c.status
                    elif kind not in c.event_types: state='NOT_APPLICABLE_EVENT_TYPE'
                    elif 'zeek' not in c.sources: state='NOT_APPLICABLE_LOGSOURCE'
                    elif c.sensor_ids and o.raw.scope.sensor not in c.sensor_ids: state='NOT_APPLICABLE_SENSOR'
                    else: raise ValueError('applicable rule outside validated native execution profile')
                    self.db.execute('INSERT INTO applicability VALUES (?,?,?)',(rid,rule,state))
                issues=list(o.diagnostics)
                issues.extend('rule contract unavailable: '+c.rule_id for c in self.contracts.values() if c.status!='SUPPORTED')
                if o.disposition=='PARTIAL': issues.append('partial native observation')
                if o.raw.family=='dns' and ('query' not in o.facts or not isinstance(o.facts['query'].value,str) or not o.facts['query'].value):
                    issues.append('required observation field missing or malformed: query')
                if o.timestamp_numeric is None: issues.append('timestamp required for routing')
                # Proof obligations for this profile: native types have no endpoint execution,
                # authentication, high-severity alert or machine ownership contract. No such
                # values may be read from opaque original_fields to manufacture signals.
                priority=0
                state='INSUFFICIENT_EVIDENCE' if issues else 'INVESTIGATE' if priority>=self.policy.investigate_threshold else 'RETAIN' if priority>0 else 'IGNORE'
                candidate=identity('whole_candidate',VERSION,self.snapshot,self.binding['policy'],rid)
                signal={'rule_signal':0,'sensor_severity':0,'rarity_signal':0,'relation_signal':0,'evidence_quality':0,'disagreement_signal':0}
                body=dict(candidate=candidate,components=signal,uncertainty=sorted(set(issues)),
                          external_history_population=0,rarity='INSUFFICIENT_HISTORY',source_record_id=rid)
                self.db.execute('INSERT INTO routing VALUES (?,?,?,?)',(rid,state,priority,canonical(body)))
                self.node(candidate,'CANDIDATE',{'source_record_id':rid,'state':state})
                self.edge(candidate,rid,'CANDIDATE_SUPPORTED_BY','PROVENANCE',binding=[rid])
            self.checkpoint('ROUTING_COMPLETE')

    def relations(self):
        with self.budget.measure('graph_relation_generation_persistence'):
            # Window work is linear in graph_postings; dedup pairs before semantic comparisons.
            self.db.execute('''INSERT OR IGNORE INTO pairs
                SELECT min(event,prev),max(event,prev) FROM
                (SELECT event,lag(event) OVER (PARTITION BY kind,key ORDER BY ts,event) AS prev FROM graph_postings)
                WHERE prev IS NOT NULL AND event!=prev''')
            for a,b in self.db.execute('SELECT a,b FROM pairs ORDER BY a,b'):
                self.budget.check()
                ac,at=self.db.execute('SELECT clock,ts FROM inventory WHERE id=?',(a,)).fetchone()
                bc,bt=self.db.execute('SELECT clock,ts FROM inventory WHERE id=?',(b,)).fetchone()
                if ac!=bc or at is None or bt is None or abs(Decimal(at)-Decimal(bt))>60: continue
                self.edge(a,b,'TEMPORALLY_NEAR','SOFT',1,[a,b])
                self.edge(a,b,'SHARED_DESTINATION','SOFT',1,[a,b])
            self.checkpoint('GRAPH_COMPLETE')

    def _journal(self, action, **data):
        last=self.db.execute('SELECT seq,hash FROM journal ORDER BY seq DESC LIMIT 1').fetchone()
        seq,previous=(last[0]+1,last[1]) if last else (1,'')
        payload=canonical(dict(action=action,version=VERSION,policy=self.binding['policy'],**data))
        h=digest(canonical([seq,previous,payload]).encode())
        self.db.execute('INSERT INTO journal VALUES (?,?,?,?)',(seq,previous,h,payload))

    def _union(self,a,b,trigger):
        ar=self.db.execute('SELECT root FROM membership WHERE event=?',(a,)).fetchone()[0]
        br=self.db.execute('SELECT root FROM membership WHERE event=?',(b,)).fetchone()[0]
        if ar==br: return
        root,retired=sorted((ar,br))
        prior=self.db.execute('SELECT revision FROM case_revision WHERE root=?',(root,)).fetchone()[0]
        retired_revision=self.db.execute('SELECT revision FROM case_revision WHERE root=?',(retired,)).fetchone()[0]
        self._journal('MERGE',root=root,retired=retired,trigger=trigger,prior_revision=prior,revision=prior+1,retired_revision=retired_revision)
        self.db.execute('UPDATE case_revision SET revision=revision+1 WHERE root=?',(root,))
        self.db.execute('UPDATE case_revision SET active=0 WHERE root=?',(retired,))
        self.db.execute('UPDATE membership SET root=? WHERE root=?',(root,retired))

    def cases(self):
        with self.budget.measure('case_revisions_grouping'):
            for (rid,) in self.db.execute('SELECT id FROM inventory ORDER BY id'):
                self.budget.check()
                self.db.execute('INSERT INTO membership VALUES (?,?)',(rid,rid))
                self.db.execute('INSERT INTO case_revision VALUES (?,1,1)',(rid,))
                self._journal('CREATE',root=rid,trigger=rid,revision=1)
            for eid,a,b,relation in self.db.execute("SELECT id,a,b,relation FROM edges WHERE class='INCIDENT_HARD' ORDER BY id"):
                if relation not in HARD: raise ValueError('case hard allowlist violation')
                self._union(a,b,eid)
            self.db.execute('''INSERT INTO anchors SELECT m.event,m.root,s.n FROM membership m
                JOIN (SELECT root,count(*) n FROM membership GROUP BY root) s ON m.root=s.root''')
            # Phase-7 direct host-to-immutable-anchor binding. Native Zeek has no
            # host assertions; this indexed join is empty for that profile.
            self.db.execute('CREATE INDEX IF NOT EXISTS inventory_host_time ON inventory(host,sort_ts,id)')
            for a,b in self.db.execute('''SELECT i.id,j.id FROM inventory i
                JOIN anchors aa ON aa.event=i.id AND aa.size>1
                JOIN inventory j ON j.host=i.host AND j.sort_ts BETWEEN i.sort_ts-60 AND i.sort_ts+60
                JOIN anchors ab ON ab.event=j.id AND ab.size=1
                WHERE i.host IS NOT NULL ORDER BY i.id,j.id'''):
                ac,at=self.db.execute('SELECT clock,ts FROM inventory WHERE id=?',(a,)).fetchone()
                bc,bt=self.db.execute('SELECT clock,ts FROM inventory WHERE id=?',(b,)).fetchone()
                if ac!=bc or at is None or bt is None or abs(Decimal(at)-Decimal(bt))>60: continue
                shared={r[0] for r in self.db.execute('''SELECT p.kind FROM graph_postings p JOIN graph_postings q
                    ON p.kind=q.kind AND p.key=q.key WHERE p.event=? AND q.event=?''',(a,b))}
                for relation,weight,needed in [('SAME_HOST',2,None),('TEMPORALLY_NEAR',1,None),
                    ('SHARED_USER',1,'user'),('SHARED_DESTINATION',1,'destination_ip')]:
                    if needed and needed not in shared: continue
                    if self.db.execute('SELECT 1 FROM edges WHERE ((a=? AND b=?) OR (a=? AND b=?)) AND relation=?',(a,b,b,a,relation)).fetchone(): continue
                    self.edge(a,b,relation,'SOFT',weight,[a,b,'direct-immutable-anchor'])
            # Immutable anchors: promotion cannot create new anchors or propagate weak joins.
            # Native Zeek host is always NULL. Nonempty host fixtures exercise the existing policy.
            self.db.execute('''INSERT OR IGNORE INTO pairs SELECT min(a,b),max(a,b) FROM edges
                WHERE class IN ('SOFT','INCIDENT_HARD')''')
            for a,b in self.db.execute('SELECT a,b FROM pairs ORDER BY a,b'):
                self.budget.check()
                ar,asz,ah=self.db.execute('SELECT root,size,host FROM anchors JOIN inventory ON event=id WHERE event=?',(a,)).fetchone()
                br,bsz,bh=self.db.execute('SELECT root,size,host FROM anchors JOIN inventory ON event=id WHERE event=?',(b,)).fetchone()
                if ar==br: continue
                families={}
                for relation,weight in self.db.execute("SELECT relation,weight FROM edges WHERE ((a=? AND b=?) OR (a=? AND b=?)) AND class='SOFT'",(a,b,b,a)):
                    fam=SOFT[relation][0]
                    families[fam]=max(families.get(fam,0),weight)
                if not families: continue
                score=sum(families.values()); failures=[]
                if asz>1 and bsz>1: failures.append('ESTABLISHED_CORE_BRIDGE_VETO')
                if asz==1 and bsz==1: failures.append('NO_ESTABLISHED_HARD_ANCHOR')
                if ah is None or ah!=bh: failures.append('CROSS_HOST_REQUIRES_OBSERVED_BINDING')
                if score<4: failures.append('INSUFFICIENT_DIRECT_SUPPORT')
                self.db.execute('INSERT INTO attempts VALUES (?,?,?,?)',(a,b,score,canonical(failures)))
                if not failures:
                    self.db.execute('INSERT INTO eligible VALUES (?,?,?,?)',(b if asz>1 else a,ar if asz>1 else br,a,b))
            for outside,anchor,a,b in self.db.execute('SELECT * FROM eligible ORDER BY outside,anchor,a,b'):
                if self.db.execute('SELECT count(DISTINCT anchor) FROM eligible WHERE outside=?',(outside,)).fetchone()[0]>1:
                    self.db.execute('UPDATE attempts SET failures=? WHERE a=? AND b=?',(canonical(['AMBIGUOUS_MULTIPLE_ANCHORS_BRIDGE_VETO']),a,b))
                else: self._union(a,b,identity('direct_soft_pair',a,b))
            self.checkpoint('CASES_GROUPED')
        with self.budget.measure('case_finalization'):
            for root,n in self.db.execute('SELECT root,count(*) FROM membership GROUP BY root ORDER BY root'):
                self.budget.check()
                h=hashlib.sha256()
                for (rid,) in self.db.execute('SELECT event FROM membership WHERE root=? ORDER BY event',(root,)): h.update((rid+'\n').encode())
                state=h.hexdigest()
                cid=identity('whole_case',VERSION,self.snapshot,self.binding['policy'],state)
                prior=self.db.execute('SELECT revision FROM case_revision WHERE root=?',(root,)).fetchone()[0]
                revision=prior+1
                self.db.execute('UPDATE case_revision SET revision=? WHERE root=?',(revision,root))
                self.db.execute('INSERT INTO case_final VALUES (?,?,?,?,?)',(cid,root,n,revision,state))
                self._journal('FINALIZE',root=root,case=cid,size=n,revision=revision,prior_revision=prior,state_hash=state)
                self.node(cid,'CASE',{'state_hash':state,'size':n,'revision':revision})
                for (rid,) in self.db.execute('SELECT event FROM membership WHERE root=? ORDER BY event',(root,)):
                    self.edge(cid,rid,'CASE_HAS_CORE_MEMBER','PROVENANCE',binding=[rid,state])
            self.checkpoint('CASES_FINALIZED')

    def hashes(self):
        output={}
        tables={'inventory':'id','global_counts':'kind,key','routing':'id','applicability':'event,rule',
                'nodes':'id','edges':'id','membership':'event','anchors':'event','attempts':'a,b','case_final':'id','case_revision':'root'}
        for table,order in tables.items():
            h=hashlib.sha256()
            for row in self.db.execute(f'SELECT * FROM {table} ORDER BY {order}'):
                self.budget.check()
                h.update(canonical(row).encode()+b'\n')
            output[table]=h.hexdigest()
        output['source']=self.index.canonical_digest()
        return output

    def verify_journal(self):
        # Replay only memberships in a disk-backed temp table, no full journal snapshot.
        self.db.execute('DROP TABLE IF EXISTS temp.replayed')
        self.db.execute('CREATE TEMP TABLE replayed(event TEXT PRIMARY KEY,root TEXT)')
        self.db.execute('CREATE INDEX temp.replayed_root ON replayed(root)')
        self.db.execute('DROP TABLE IF EXISTS temp.replayed_revision')
        self.db.execute('CREATE TEMP TABLE replayed_revision(root TEXT PRIMARY KEY,revision INTEGER,active INTEGER)')
        previous=''; expected=1
        for seq,prior,h,body in self.db.execute('SELECT * FROM journal ORDER BY seq'):
            self.budget.check()
            if seq!=expected or prior!=previous or h!=digest(canonical([seq,prior,body]).encode()): raise ValueError('journal chain invalid')
            d=json.loads(body)
            if d['version']!=VERSION or d['policy']!=self.binding['policy']: raise ValueError('journal policy invalid')
            if d['action']=='CREATE':
                if d['revision']!=1: raise ValueError('invalid initial revision')
                self.db.execute('INSERT INTO replayed VALUES (?,?)',(d['root'],d['root']))
                self.db.execute('INSERT INTO replayed_revision VALUES (?,1,1)',(d['root'],))
            elif d['action']=='MERGE':
                prior=self.db.execute('SELECT revision,active FROM replayed_revision WHERE root=?',(d['root'],)).fetchone()
                retired=self.db.execute('SELECT revision,active FROM replayed_revision WHERE root=?',(d['retired'],)).fetchone()
                if prior!=(d['prior_revision'],1) or retired!=(d['retired_revision'],1) or d['revision']!=prior[0]+1:
                    raise ValueError('invalid merge revision')
                trigger=self.db.execute("SELECT 1 FROM edges WHERE id=? AND class='INCIDENT_HARD'",(d['trigger'],)).fetchone()
                if not trigger:
                    trigger=any(identity('direct_soft_pair',a,b)==d['trigger'] for a,b in self.db.execute("SELECT a,b FROM attempts WHERE failures='[]'"))
                if not trigger: raise ValueError('merge lacks accepted evidence trigger')
                self.db.execute('UPDATE replayed SET root=? WHERE root=?',(d['root'],d['retired']))
                self.db.execute('UPDATE replayed_revision SET revision=? WHERE root=?',(d['revision'],d['root']))
                self.db.execute('UPDATE replayed_revision SET active=0 WHERE root=?',(d['retired'],))
            elif d['action']=='FINALIZE':
                prior=self.db.execute('SELECT revision,active FROM replayed_revision WHERE root=?',(d['root'],)).fetchone()
                if prior!=(d['prior_revision'],1) or d['revision']!=prior[0]+1: raise ValueError('invalid final revision')
                self.db.execute('UPDATE replayed_revision SET revision=? WHERE root=?',(d['revision'],d['root']))
                hstate=hashlib.sha256()
                for (rid,) in self.db.execute('SELECT event FROM replayed WHERE root=? ORDER BY event',(d['root'],)): hstate.update((rid+'\n').encode())
                if hstate.hexdigest()!=d['state_hash']: raise ValueError('journal final membership invalid')
            else: raise ValueError('unknown revision action')
            previous=h; expected+=1
        if self.db.execute('SELECT * FROM membership EXCEPT SELECT * FROM replayed').fetchone() or self.db.execute('SELECT * FROM replayed EXCEPT SELECT * FROM membership').fetchone(): raise ValueError('journal replay mismatch')
        if self.db.execute('SELECT * FROM case_revision EXCEPT SELECT * FROM replayed_revision').fetchone(): raise ValueError('revision replay mismatch')
        self.db.execute('DROP TABLE temp.replayed_revision')
        self.db.execute('DROP TABLE temp.replayed')
        return expected-1

    def execute(self):
        row=self.db.execute("SELECT value FROM metadata WHERE key='snapshot'").fetchone()
        if not row: raise ValueError('source inventory not finalized')
        self.snapshot=row[0]
        if self.index.canonical_digest()!=self.snapshot: raise ValueError('source snapshot changed')
        self.build_global()
        if not self.db.execute('SELECT 1 FROM inventory LIMIT 1').fetchone(): raise ValueError('no supported observations admitted')
        self.route(); self.relations(); self.cases()
        with self.budget.measure('integrity_finalization'):
            self.verify_journal()
            if self.db.execute('PRAGMA foreign_key_check').fetchone(): raise ValueError('dangling reference')
            self.result_hashes=self.hashes()
        # Caller seals only after bounded downstream work and final resource check.
        return self.result_hashes

    def seal(self):
        self.budget.check()
        self.db.execute("INSERT OR REPLACE INTO execution_checkpoint VALUES ('final',?)",(canonical(self.result_hashes),))
        self.checkpoint('COMPLETE')
