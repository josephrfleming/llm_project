"""Indexed, sparse deterministic joins. Phase-1/2 source contracts stay unchanged."""
from collections import defaultdict, Counter
from pathlib import Path
import ipaddress
import json
from evidence_first_soc.provenance import stable_id, digest
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.ir import ObservationStatus
from .models import Graph, Node, Edge, Snapshot, TimeEvidence
from .time import nearby, VERSION as TIME_VERSION

VERSION='graph/3.0.0'
IDENTITY_VERSION='identity/3.0.0'
GROUP_VERSION='grouping/3.0.0'
HARD='HARD_OBSERVED_OR_DETERMINISTIC'
SOFT='SOFT_HEURISTIC_RELATION'

def canonical(obj):
    if hasattr(obj,'model_dump'): obj=obj.model_dump(mode='json')
    return json.dumps(obj,sort_keys=True,separators=(',',':')).encode()

def implementation_hash():
    return digest(b''.join(p.name.encode()+p.read_bytes() for p in sorted(Path(__file__).parent.glob('*.py'))))

def value(event,key):
    fact=event.facts.get(key)
    if fact and fact.status == ObservationStatus.OBSERVED and isinstance(fact.value,(str,int)) and not isinstance(fact.value,bool):
        return str(fact.value) if str(fact.value) else None
    return None

def extension(event,key):
    if event.source not in ('sysmon','wazuh'): return None
    raw=event.original_fields
    win=raw.get('data',{}).get('win',{})
    fields=win.get('eventdata',raw.get('EventData',{}))
    v=fields.get(key,fields.get(key[0].lower()+key[1:]))
    return str(v) if isinstance(v,(str,int)) and not isinstance(v,bool) and str(v) else None

def refs(events):
    return tuple({e.raw_reference.raw_record_id:e.raw_reference for e in sorted(events,key=lambda e:e.event_id)}.values())

def build(events, candidates=(), *, store, time_evidence=None):
    events=tuple(sorted(events,key=lambda e:e.event_id))
    if not events or len({e.event_id for e in events}) != len(events):
        raise ValueError('nonempty unique events required')
    for e in events:
        r=store.reference(e.raw_reference.raw_record_id)
        if r != e.raw_reference or normalize(r,store.read_raw(r.raw_record_id)) != e:
            raise ValueError('graph event differs from raw replay')
    by_id={e.event_id:e for e in events}
    candidates=tuple(sorted(candidates,key=lambda c:c.candidate_id))
    if len({c.candidate_id for c in candidates}) != len(candidates): raise ValueError('duplicate candidates')
    for c in candidates:
        if not set(c.source_event_ids) <= by_id.keys(): raise ValueError('candidate support outside snapshot; include history')
        if set(r.raw_record_id for r in c.provenance) != set(by_id[i].raw_reference.raw_record_id for i in c.source_event_ids):
            raise ValueError('candidate provenance mismatch')
    supplied=time_evidence or {}
    if not supplied.keys() <= by_id.keys(): raise ValueError('time evidence outside snapshot')
    times={e.event_id:supplied.get(e.event_id,TimeEvidence(observed_timestamp=e.timestamp,
        source_clock=e.source+':'+e.sensor+(':'+str(extension(e,'MachineGuid') or value(e,'host') or e.event_id) if e.source in ('sysmon','wazuh') else ''),ingest_timestamp=e.raw_reference.ingest_timestamp,
        provenance=(e.raw_reference,),assumptions=('one-second default precision; same-clock relative stability assumed',))) for e in events}
    for eid,t in times.items():
        if t.observed_timestamp != by_id[eid].timestamp or t.ingest_timestamp != by_id[eid].raw_reference.ingest_timestamp or by_id[eid].raw_reference not in t.provenance:
            raise ValueError('time metadata must preserve observed and ingest timestamps and provenance')
    raw_hash=digest(canonical([r.model_dump(mode='json') for r in refs(events)]))
    normalized=digest(canonical([e.model_dump(mode='json') for e in events]))
    th=digest(canonical({k:v.model_dump(mode='json') for k,v in sorted(times.items())}))
    config=dict(raw_evidence_snapshot=raw_hash,normalized_event_snapshot=normalized,
        rule_snapshot=tuple(sorted({c.ruleset_snapshot for c in candidates})),
        routing_policy_version=tuple(sorted({c.policy_version for c in candidates})),
        routing_policy_hashes=tuple(sorted({c.policy_sha256 for c in candidates})),
        graph_builder_version=VERSION,identity_policy_version=IDENTITY_VERSION,temporal_policy_version=TIME_VERSION,
        grouping_policy_version=GROUP_VERSION,implementation_sha256=implementation_hash(),temporal_evidence_snapshot=th)
    snapshot=Snapshot(snapshot_id=stable_id('snapshot',canonical(config).decode(),digest(canonical([c.model_dump(mode='json') for c in candidates]))),**config)
    nodes={}; node_support=defaultdict(set); edges={}; index={k:defaultdict(set) for k in ('host','process','user','destination_ip','domain','file_path','time_bucket','candidate_id','auth_session')}
    memberships={}; identities={}; stats=Counter({'relationship_lookups':0,'index_hit_count':0})
    def node(nid,kind,label,basis,strength,support,assumptions=(),status='DERIVED_DETERMINISTIC'):
        node_support[nid].update(support)
        if nid in nodes: return nid
        nodes[nid]=Node(node_id=nid,node_type=kind,label=label,identity_basis=basis,strength=strength,
            evidence=tuple(support),derivation=IDENTITY_VERSION,assumptions=tuple(assumptions),
            provenance=refs([by_id[i] for i in support]),epistemic_status=status)
        return nid
    def edge(a,b,rel,support,hard=True,strength='EXACT',weight=0,assumptions=()):
        support=tuple(sorted(set(support)))
        eid=stable_id('gedge',a,b,rel,*support,VERSION,str(hard),str(weight),snapshot.snapshot_id)
        edges[eid]=Edge(edge_id=eid,relation_type=rel,source_node=a,target_node=b,supporting_event_ids=support,
            derivation='indexed.'+rel,derivation_version=VERSION,epistemic_status='DERIVED_DETERMINISTIC' if hard else 'HEURISTIC',
            hardness=HARD if hard else SOFT,strength=strength,temporal_scope=tuple(times[i] for i in support),
            provenance=refs([by_id[i] for i in support]),weight=weight,assumptions=tuple(assumptions))
    for e in events:
        eid=e.event_id
        node(eid,'EVENT',e.event_type,'RAW_NORMALIZATION','EXACT',[eid],status='OBSERVATION')
        raw=e.raw_reference.raw_record_id
        node(raw,'RAW_RECORD',raw,'RAW_RECORD_ID','EXACT',[eid],status='OBSERVATION')
        sensor=stable_id('sensor',e.source,e.sensor)
        node(sensor,'SENSOR',e.sensor,'SOURCE_SENSOR_NAMESPACE','EXACT',[eid])
        edge(eid,raw,'DERIVED_FROM',[eid]); edge(eid,sensor,'EVENT_FROM_SENSOR',[eid])
        ids={}; keys={}; scope=e.source+':'+e.sensor
        host=value(e,'host'); machine=extension(e,'MachineGuid')
        hostkey=stable_id('hostscope',scope,machine or host or eid)
        def entity(kind,label,basis,strength,parts,idx=None,join=None,assumptions=()):
            nid=stable_id(kind.lower(),basis,*parts)
            node(nid,kind,label,basis,strength,[eid],assumptions)
            ids[kind]=nid
            if idx and join is not None: index[idx][join].add(eid); keys[idx]=join
            edge(eid,nid,'OBSERVED_ON' if kind=='HOST' else 'DERIVED_FROM',[eid])
            return nid
        if host or machine:
            entity('HOST',host or machine,'MACHINE_GUID' if machine else 'SCOPED_HOST_NAME','EXACT' if machine else 'STRONG',
                [scope,machine or host], 'host',hostkey,() if machine else ('host name stable within sensor namespace; rename/reassignment unresolved',))
        guid=value(e,'process_guid'); pid=value(e,'pid'); start=extension(e,'ProcessStartTime'); boot=extension(e,'BootId')
        if guid or pid:
            exact=bool(machine and (guid or (pid and start and boot)))
            basis='SCOPED_PROCESS_GUID' if guid else 'PID_BOOT_START' if pid and start and boot else 'PID_OBSERVATION_ONLY'
            parts=[hostkey,guid] if guid else [hostkey,boot,start,pid] if boot and start else [eid,pid]
            parts=[str(p) for p in parts]
            strength='EXACT' if exact else 'STRONG' if guid and host else 'UNRESOLVED'
            if not host and not machine: parts=[eid]+parts
            nid=entity('PROCESS',guid or pid,basis,strength,parts,'process','|'.join(parts),
                () if exact else ('PID alone never unifies lifetimes; GUID requires stable host scope',))
        sid=extension(e,'UserSid') or extension(e,'TargetUserSid'); user=value(e,'user')
        if sid or user:
            entity('USER',user or sid,'SCOPED_ACCOUNT_SID' if sid else 'USERNAME_OBSERVATION_ONLY','EXACT' if sid and machine else 'UNRESOLVED',
                [hostkey,sid] if sid else [eid,user],'user',hostkey+':'+(sid or user),
                () if sid and machine else ('display username does not identify a principal',))
        logon=extension(e,'LogonId') or extension(e,'TargetLogonId')
        if logon:
            exact=bool(machine and boot)
            entity('AUTH_SESSION',logon,'HOST_BOOT_LOGON' if exact else 'LOGON_OBSERVATION_ONLY','EXACT' if exact else 'UNRESOLVED',
                [hostkey,boot,logon] if exact else [eid,logon],'auth_session',hostkey+':'+str(boot)+':'+logon,
                () if exact else ('missing boot or stable host; possible reuse',))
        for field,kind,idx,basis in [('dst_ip','IP_ADDRESS','destination_ip','SCOPED_ADDRESS_TIME_BUCKET'),
                ('dns_name','DOMAIN','domain','DNS_NAME_IDENTITY'),('filename','FILE','file_path','PATH_IDENTITY')]:
            val=value(e,field)
            if val is None: continue
            if kind=='IP_ADDRESS':
                try: val=str(ipaddress.ip_address(val))
                except ValueError: continue
            bucket=str(int(e.timestamp.timestamp()//60)) if e.timestamp else eid
            parts=[scope,hostkey if host or machine else 'sensor-network-scope',bucket,val] if kind=='IP_ADDRESS' else [hostkey,val] if kind=='FILE' else [scope,val.lower().rstrip('.')]
            entity(kind,val,basis,'EXACT',parts,idx,'|'.join(parts),
                ('address identity within scope/time bucket, not endpoint ownership',) if kind=='IP_ADDRESS' else ('path identity does not imply file content',) if kind=='FILE' else ('DNS name identity does not imply common infrastructure',))
        if e.timestamp: index['time_bucket'][times[eid].source_clock+':'+str(int(e.timestamp.timestamp()//60))].add(eid)
        if e.event_type=='network_connection' and 'PROCESS' in ids: edge(ids['PROCESS'],eid,'PROCESS_OPENED_CONNECTION',[eid])
        # Only Sysmon event 11 observes creation; delete/fileinfo events do not.
        rawcode=e.original_fields.get('EventID',e.original_fields.get('System',{}).get('EventID'))
        if rawcode is None: rawcode=e.original_fields.get('data',{}).get('win',{}).get('system',{}).get('eventID')
        if str(rawcode)=='11' and 'PROCESS' in ids and 'FILE' in ids: edge(ids['PROCESS'],ids['FILE'],'PROCESS_CREATED_FILE',[eid])
        if str(rawcode)=='4624' and 'USER' in ids and 'HOST' in ids: edge(ids['USER'],ids['HOST'],'USER_AUTHENTICATED_TO_HOST',[eid])
        memberships[eid]=ids; identities[eid]=keys
    # Sparse adjacency per indexed identity. Dense populations never expand into all pairs.
    pairs=set()
    for name in ('host','process','user','destination_ip','domain','file_path','auth_session'):
        for key,members in sorted(index[name].items()):
            ordered=sorted(members,key=lambda i:(times[i].observed_timestamp or times[i].ingest_timestamp,i))
            stats['index_hit_count']+=len(ordered)
            stats['index_hits_'+name]+=len(ordered)
            for a,b in zip(ordered,ordered[1:]): pairs.add(tuple(sorted((a,b))))
    for a,b in sorted(pairs):
        stats['relationship_lookups']+=1
        ea,eb=by_id[a],by_id[b]; ia,ib=identities[a],identities[b]
        shared={k for k in ia if ia[k]==ib.get(k)}
        near=nearby(times[a],times[b])
        if 'process' in shared:
            exact=nodes[memberships[a]['PROCESS']].strength=='EXACT'
            rel='PROCESS_OPENED_CONNECTION' if {ea.event_type,eb.event_type}=={'process_creation','network_connection'} else 'SAME_PROCESS'
            source,target=(b,a) if rel=='PROCESS_OPENED_CONNECTION' and eb.event_type=='process_creation' else (a,b)
            edge(source,target,rel if exact else 'SHARED_PROCESS_LINEAGE',[a,b],exact,'EXACT' if exact else 'STRONG',4,
                () if exact else ('process GUID scope has unresolved host identity',))
        if 'auth_session' in shared and near:
            exact=nodes[memberships[a]['AUTH_SESSION']].strength=='EXACT'
            edge(a,b,'POSSIBLY_SAME_SESSION',[a,b],False,'STRONG' if exact else 'WEAK',4 if exact else 1,('session membership does not prove causal sequence',))
        if near:
            edge(a,b,'TEMPORALLY_NEAR',[a,b],False,'WEAK',1,('temporal proximity is not causation',))
            for name,rel,weight in [('host','SAME_HOST',2),('user','SHARED_USER',1),('destination_ip','SHARED_DESTINATION',1),('domain','SHARED_DESTINATION',1),('file_path','POSSIBLY_RELATED',1)]:
                if name in shared: edge(a,b,rel,[a,b],False,'WEAK',weight,('contextual join; not observed causation',))
    # Parent lookup uses scoped GUID index rather than scanning the event population.
    for e in events:
        parent=value(e,'parent_process_guid')
        if not parent or 'host' not in identities[e.event_id]: continue
        key=identities[e.event_id]['host']+'|'+parent
        stats['relationship_lookups']+=1
        for pid in sorted(index['process'].get(key,())):
            p=by_id[pid]
            if p.event_type!='process_creation' or pid==e.event_id: continue
            exact=nodes[memberships[pid]['PROCESS']].strength=='EXACT'
            edge(pid,e.event_id,'PROCESS_PARENT_OF' if exact else 'SHARED_PROCESS_LINEAGE',[pid,e.event_id],exact,'EXACT' if exact else 'STRONG',4)
    for c in candidates:
        node(c.candidate_id,'CANDIDATE',c.routing_decision.value,'PHASE2_CANDIDATE_ID','EXACT',c.source_event_ids)
        for eid in sorted(c.source_event_ids):
            index['candidate_id'][c.candidate_id].add(eid)
            edge(c.candidate_id,eid,'CANDIDATE_SUPPORTED_BY',[eid])
    for nid,n in nodes.items():
        support=tuple(sorted(node_support[nid]))
        nodes[nid]=n.model_copy(update={'evidence':support,'provenance':refs([by_id[i] for i in support])})
    degree=Counter()
    for e in edges.values(): degree[e.source_node]+=1; degree[e.target_node]+=1
    stats.update(nodes=len(nodes),edges=len(edges),maximum_degree=max(degree.values(),default=0))
    return Graph(snapshot=snapshot,nodes=tuple(nodes[k] for k in sorted(nodes)),edges=tuple(edges[k] for k in sorted(edges)),
        events=events,candidates=candidates,times=tuple(sorted(times.items())),
        indexes={k:{key:tuple(sorted(v)) for key,v in sorted(idx.items())} for k,idx in index.items()},metrics=dict(stats))
