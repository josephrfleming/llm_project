"""Derived, snapshot-bound temporal join indexes. They never constitute evidence."""
from bisect import bisect_left, bisect_right
from collections import defaultdict, Counter
from datetime import datetime, timezone
from pathlib import Path
from evidence_first_soc.ir import Event
from evidence_first_soc.correlation import correlate
from .bindings import read_field
from .engine import canonical, digest, make_signal

SCHEMA = 'routing-temporal-index/1.0.0'
IMPLEMENTATION = 'INDEXED_V1'
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

def code_hash():
    return digest(b''.join(p.name.encode()+p.read_bytes() for p in
        (Path(__file__), Path(__file__).with_name('indexed_engine.py'))))

def micros(t):
    delta=t-EPOCH
    return (delta.days*86400+delta.seconds)*1000000+delta.microseconds

class TemporalIndex:
    """Owned event copies; batch rebuild authoritative, no persisted result cache.

    Mutation invalidates the current seal. Queries rebuild dirty postings. Snapshot
    identities hash full normalized events, not just keys used for acceleration.
    """
    def __init__(self, events=(), window_seconds=60):
        if type(window_seconds) is not int or not 0 <= window_seconds <= 86400:
            raise ValueError('unsupported temporal window')
        self.window_seconds=window_seconds
        self._events={}; self._dirty=True
        for event in events: self.add_event(event)
        self.rebuild()

    def add_event(self,event):
        event=Event.model_validate(event.model_dump() if isinstance(event,Event) else event)
        if event.event_id in self._events: raise ValueError('duplicate event IDs')
        self._events[event.event_id]=event; self._dirty=True

    def remove_event(self,event_id):
        if event_id not in self._events: raise ValueError('event outside snapshot')
        del self._events[event_id]; self._dirty=True

    def rebuild(self):
        self._postings=defaultdict(list); self._queries=defaultdict(list); self._repeat={}
        self._fields={}; self._times={}; self.stats=Counter()
        for eid,e in sorted(self._events.items()):
            f={name:read_field(e,name) for name in ('ProcessGuid','ParentProcessGuid','DestinationIp','Image')}
            self._fields[eid]=f
            if e.timestamp is None: continue
            t=micros(e.timestamp); self._times[eid]=t
            host=sorted({x.key for x in e.entities if x.kind=='host'})
            users=sorted({x.key for x in e.entities if x.kind=='user'})
            processes=sorted({x.key for x in e.entities if x.kind=='process'})
            sensor=e.sensor; typ=e.event_type
            def post(key): self._postings[key].append((t,eid))
            def query(family,key,direction): self._queries[eid].append((family,key,direction))
            if typ=='process_creation':
                for h in host:
                    if f['ProcessGuid'][0]=='PRESENT':
                        key=(sensor,h,f['ProcessGuid'][1]); post(('parent',)+key)
                        query('parent_process',('child',)+key,'forward')
                    if f['ParentProcessGuid'][0]=='PRESENT':
                        key=(sensor,h,f['ParentProcessGuid'][1]); post(('child',)+key)
                        query('parent_process',('parent',)+key,'backward')
            if typ in ('process_creation','network_connection') and f['ProcessGuid'][0]=='PRESENT':
                for key in processes:
                    post(('process',sensor,key,typ))
                    other='network_connection' if typ=='process_creation' else 'process_creation'
                    query('process_network_connection',('process',sensor,key,other),'forward' if typ=='process_creation' else 'backward')
            if typ in ('authentication','process_creation'):
                for h in host:
                    for u in users:
                        post(('auth',sensor,h,u,typ))
                        other='process_creation' if typ=='authentication' else 'authentication'
                        query('authentication_then_process',('auth',sensor,h,u,other),'forward' if typ=='authentication' else 'backward')
            if typ in ('alert','network_connection') and f['DestinationIp'][0]=='PRESENT':
                key=(sensor,f['DestinationIp'][1]); post(('destination',)+key+(typ,))
                other='network_connection' if typ=='alert' else 'alert'
                query('alert_matching_destination',('destination',)+key+(other,),'both')
            if host and f['Image'][0]=='PRESENT':
                for h in host: post(('repeat',sensor,typ,h,f['Image'][1]))
                # Historical query takes first entity host, not lexicographically first.
                first=next(x.key for x in e.entities if x.kind=='host')
                self._repeat[eid]=('repeat',sensor,typ,first,f['Image'][1])
        self._postings={key:tuple(sorted(values)) for key,values in self._postings.items()}
        self._clock_arrays={key:tuple(t for t,eid in values) for key,values in self._postings.items()}
        self._provenance=dict(source_snapshot=digest(canonical([e.model_dump(mode='json') for _,e in sorted(self._events.items())])),index_schema=SCHEMA,build_code_sha256=code_hash(),window_seconds=self.window_seconds)
        self._dirty=False
        return self

    def _ready(self):
        if self._dirty: self.rebuild()

    @property
    def provenance(self):
        self._ready(); return dict(self._provenance)

    def validate_provenance(self,expected):
        if self.provenance!=expected: raise ValueError('stale index provenance; rebuild required')

    def logical_entries(self):
        self._ready()
        return [(key,list(values)) for key,values in sorted(self._postings.items())]

    def _lookup(self,key,t,direction):
        self.stats['index_lookups']+=1
        values=self._postings.get(key,()); clocks=self._clock_arrays.get(key,())
        w=self.window_seconds*1000000
        lo=t if direction=='forward' else t-w
        hi=t if direction=='backward' else t+w
        left=bisect_left(clocks,lo); right=bisect_right(clocks,hi)
        self.stats['posting_entries_returned']+=right-left
        return [eid for _,eid in values[left:right]]

    def query_candidate_neighbors(self,event_id):
        self._ready()
        if event_id not in self._events: raise ValueError('event outside snapshot')
        hits=defaultdict(set)
        for family,key,direction in self._queries.get(event_id,()):
            for neighbor in self._lookup(key,self._times[event_id],direction):
                if neighbor!=event_id:
                    hits[neighbor].add(family)
                    self.stats['pair_discoveries']+=1
        return {eid:tuple(sorted(families)) for eid,families in sorted(hits.items())}

    def candidate_pairs(self):
        self._ready(); pairs=defaultdict(set)
        for eid in sorted(self._events):
            for neighbor,families in self.query_candidate_neighbors(eid).items():
                pairs[tuple(sorted((eid,neighbor)))].update(families)
        self.stats['candidate_pairs_generated']=len(pairs)
        return [(a,b,tuple(sorted(families))) for (a,b),families in sorted(pairs.items())]

    def repeated_members(self,event_id):
        self._ready()
        key=self._repeat.get(event_id)
        if key is None: return []
        ids=self._lookup(key,self._times[event_id],'backward')
        self.stats['repeated_membership_visits']+=len(ids)
        return [self._events[eid] for eid in ids]

    def report(self):
        self._ready()
        return dict(provenance=self.provenance,events=len(self._events),buckets=len(self._postings),
            posting_entries=sum(map(len,self._postings.values())),maximum_bucket_size=max(map(len,self._postings.values()),default=0),**self.stats)


def native_temporal(events,policy,diagnostics=None):
    index=TemporalIndex(events,policy.window_seconds); result=[]
    for aid,bid,families in index.candidate_pairs():
        a,b=index._events[aid],index._events[bid]
        index.stats['predicate_evaluations']+=1
        if {'parent_process','process_network_connection'} & set(families):
            # Keep the historical predicate, relation orientation and derivation authoritative.
            for edge in correlate([a,b],policy.window_seconds):
                if edge.relationship_type not in ('parent_process','process_network_connection'): continue
                source,target=index._events[edge.source_event],index._events[edge.target_event]
                if source.sensor!=target.sensor or source.timestamp is None or target.timestamp is None: continue
                identities=[(source,'ProcessGuid'),(target,'ParentProcessGuid')] if edge.relationship_type=='parent_process' else [(source,'ProcessGuid'),(target,'ProcessGuid')]
                if any(read_field(e,f)[0]!='PRESENT' for e,f in identities): continue
                if 0 <= (target.timestamp-source.timestamp).total_seconds() <= policy.window_seconds:
                    result.append(make_signal('relation_signal',edge.relationship_type,[source,target],policy.relation_weight,f'temporal.{edge.relationship_type}.window={policy.window_seconds}'))
        if a.sensor!=b.sensor or a.timestamp is None or b.timestamp is None or abs((b.timestamp-a.timestamp).total_seconds())>policy.window_seconds: continue
        shared={(x.kind,x.key) for x in a.entities}&{(x.kind,x.key) for x in b.entities}
        if {a.event_type,b.event_type}=={'authentication','process_creation'}:
            auth,process=(a,b) if a.event_type=='authentication' else (b,a)
            if auth.timestamp<=process.timestamp and {'host','user'}<={k for k,_ in shared}:
                result.append(make_signal('relation_signal','authentication_then_process',[auth,process],policy.relation_weight,f'temporal.authentication_then_process.window={policy.window_seconds}'))
        if {a.event_type,b.event_type}=={'alert','network_connection'}:
            left,right=read_field(a,'DestinationIp'),read_field(b,'DestinationIp')
            if left[0]==right[0]=='PRESENT' and left[1]==right[1]:
                result.append(make_signal('relation_signal','alert_matching_destination',[a,b],policy.relation_weight,f'temporal.alert_matching_destination.window={policy.window_seconds}'))
    for eid in sorted(index._events):
        members=index.repeated_members(eid)
        if len(members)>=policy.repeated_count:
            result.append(make_signal('relation_signal','repeated_executable',members,policy.relation_weight,f'temporal.repeated_executable.window={policy.window_seconds}.gte={policy.repeated_count}',len(members)))
    result=sorted({s.signal_id:s for s in result}.values(),key=lambda s:s.signal_id)
    index.stats['relations_emitted']=len(result)
    if diagnostics is not None: diagnostics.update(index.report())
    return result
