"""Bounded source-centered navigation; this type is never a case/alert/incident."""
import json
from collections import Counter,defaultdict
from pathlib import Path
from typing import Literal
from evidence_first_soc.ir import Typed
from evidence_first_soc.zeek_native.layer import (SourceIndex,SourceReference,Locator,canonical,digest,trace_raw)
from .consumers import require_relation

VERSION='connection-view/1.0.0'
RELATION='REPORTED_ON_ZEEK_CONNECTION'
SUMMARY_FIELDS=('proto','service','duration','orig_bytes','resp_bytes','orig_pkts','resp_pkts',
                'orig_ip_bytes','resp_ip_bytes','missed_bytes','conn_state','local_orig','local_resp')
REQUIREMENTS={
 'CONNECTION_SUMMARY':('conn','connection_summary'), 'DNS_TRANSACTION':('dns','dns_transaction'),
 'TLS_OBSERVATION':('ssl','tls_handshake_observation'), 'HTTP_TRANSACTION':('http','http_transaction'),
 'FILE_ANALYSIS':('files','file_analysis_observation'), 'QUIC_OBSERVATION':('quic','quic_protocol_observation'),
 'NTP_OBSERVATION':('ntp','ntp_observation'), 'PROCESS_OBSERVATION':('sysmon','process_creation'),
 'ENDPOINT_FILE_CREATION':('sysmon','file_creation'),
}

class ConnectionView(Typed):
    version: str=VERSION
    kind: Literal['CONNECTION_VIEW']='CONNECTION_VIEW'
    snapshot: str
    reference: SourceReference
    source_record_ids: tuple[str,...]
    source_record_count: int
    source_family_distribution: dict[str,int]
    sections: dict[str,list]
    raw_references: tuple[Locator,...]
    uncertainty: tuple[str,...]
    reference_status: str
    epistemic_limit: str='source association only; no incident membership, causality, authorization, benignness or endpoint execution'

class AssociationClaim(Typed):
    version: str=VERSION
    predicate: str
    source_record_id: str
    source_type: str
    connection_reference: str
    relation: str=RELATION

class ConnectionViews:
    def __init__(self,index: SourceIndex):
        self.index=index
        self._inventory={}; self._inventory_snapshot=None

    def _check(self,ref,consumer):
        require_relation(consumer,RELATION)
        r=self.index.reference(ref)
        if r.kind!='ZEEK_CONNECTION': raise ValueError('connection reference required')
        row=self.index.db.execute("SELECT value FROM metadata WHERE key='snapshot'").fetchone()
        if not row: raise ValueError('source index must be finalized')
        return r,row[0]

    def prepare_inventory(self):
        row=self.index.db.execute("SELECT value FROM metadata WHERE key='snapshot'").fetchone()
        if not row: raise ValueError('source index must be finalized')
        if self._inventory_snapshot==row[0]: return
        inventory=defaultdict(Counter)
        for family,sensor,capture,kind,count in self.index.db.execute("""SELECT family,
            json_extract(body,'$.raw.scope.sensor'),json_extract(body,'$.raw.scope.capture'),
            json_extract(body,'$.observation_type'),count(*) FROM records GROUP BY 1,2,3,4"""):
            inventory[sensor,capture,family][kind]=count
        self._inventory=dict(inventory);self._inventory_snapshot=row[0]

    def source_linked_ids(self,ref,*,within=None,exclude=()):
        self._check(ref,'connection_view')
        query='SELECT DISTINCT record_id FROM links WHERE ref_id=? AND relation=?'
        args=[ref,RELATION]
        if within is not None:
            within=tuple(sorted(set(within)))
            if not within: return ()
            if len(within)>10000: raise ValueError('bounded inventory filter exceeds 10000 IDs')
            query+=' AND record_id IN ('+','.join('?' for _ in within)+')';args+=list(within)
        excluded=set(exclude)
        return tuple(r[0] for r in self.index.db.execute(query+' ORDER BY record_id',args) if r[0] not in excluded)

    def records(self,ref,*,limit=100):
        self._check(ref,'connection_view'); cursor=None
        while True:
            page=self.index.page(ref,limit=limit,cursor=cursor)
            for o in page['records']:
                if not self.index.db.execute('SELECT 1 FROM links WHERE record_id=? AND ref_id=? AND relation=?',
                    (o.source_record_id,ref,RELATION)).fetchone():
                    raise ValueError('unapproved connection relation')
                yield o
            cursor=page['cursor']
            if not cursor: break

    def build(self,ref,*,page_size=100):
        reference,snapshot=self._check(ref,'connection_view')
        ids=[]; refs=[]; families=Counter(); sections=defaultdict(list); diagnostics=set(); endpoints=defaultdict(list)
        for o in self.records(ref,limit=page_size):
            ids.append(o.source_record_id); refs.append(o.raw); families[o.raw.family]+=1
            sections[o.observation_type].append(o.source_record_id)
            if o.observation_type=='connection_summary':
                sections['conn_summaries'].append(dict(source_record_id=o.source_record_id,
                    fields={k:o.facts[k].model_dump(mode='json') for k in SUMMARY_FIELDS if k in o.facts},
                    endpoints=[e.model_dump(mode='json') for e in o.endpoints],raw=o.raw.model_dump(mode='json')))
            for endpoint in o.endpoints:
                endpoints[canonical(endpoint.model_dump(mode='json'))].append(o.source_record_id)
            diagnostics.update(o.diagnostics)
            if o.disposition!='ACCEPTED': diagnostics.add(o.disposition+':'+o.raw.family)
        if endpoints:
            sections['endpoint_assertions']=[dict(endpoint=json.loads(k),source_record_ids=v) for k,v in sorted(endpoints.items())]
        status=self.index.reference_status(ref)
        if status['status']!='RESOLVED': diagnostics.add('REFERENCE_'+status['status'])
        return ConnectionView(snapshot=snapshot,reference=reference,source_record_ids=tuple(ids),source_record_count=len(ids),
            source_family_distribution=dict(sorted(families.items())),sections=dict(sorted(sections.items())),
            raw_references=tuple(refs),uncertainty=tuple(sorted(diagnostics)),reference_status=status['status'])

    def disclosure(self,ref,level,*,record_id=None,limit=100,cursor=None,raw_root=None):
        reference,snapshot=self._check(ref,'connection_disclosure')
        base=dict(kind='CONNECTION_VIEW',version=VERSION,reference_id=ref,snapshot=snapshot,level=level)
        if level in (0,1):
            view=self.build(ref)
            if level==0:
                # If no conn summary exists, expose uncertainty; don't invent endpoints.
                return dict(**base,summary=view.sections.get('conn_summaries'),source_record_count=view.source_record_count,
                    uncertainty=view.uncertainty,reference_status=view.reference_status,next_level=1)
            return dict(**base,families=view.source_family_distribution,source_record_count=view.source_record_count,next_level=2)
        if level==2:
            page=self.index.page(ref,limit=limit,cursor=cursor)
            return dict(**base,observations=[dict(source_record_id=o.source_record_id,source_type=o.observation_type,
                family=o.raw.family,disposition=o.disposition,raw=o.raw.model_dump(mode='json'),next_level=3) for o in page['records']],cursor=page['cursor'])
        if level not in (3,4,5): raise ValueError('level outside 0..5')
        if not record_id or not self.index.db.execute('SELECT 1 FROM links WHERE record_id=? AND ref_id=? AND relation=?',
            (record_id,ref,RELATION)).fetchone(): raise ValueError('record is not a member of this connection view')
        o=self.index.get(record_id)
        if level==3:
            return dict(**base,source_record_id=record_id,source_type=o.observation_type,
                fields={k:v.model_dump(mode='json') for k,v in o.facts.items()},
                endpoints=[e.model_dump(mode='json') for e in o.endpoints],timestamp_numeric=o.timestamp_numeric,
                timestamp_meaning=o.timestamp_meaning,uncertainty=o.diagnostics,disposition=o.disposition,
                raw=o.raw.model_dump(mode='json'),next_level=4)
        if level==4: return dict(**base,observation=o.model_dump(mode='json'),next_level=5)
        if raw_root is None: raise ValueError('raw root required')
        raw=trace_raw(o,Path(raw_root))
        return dict(**base,source_record_id=record_id,raw_reference=o.raw.model_dump(mode='json'),
            raw_utf8=raw.decode('utf-8'),raw_sha256=digest(raw))

    def render(self,ref):
        self._check(ref,'connection_renderer')
        # JSON escaping preserves hostile source text without terminal escape injection.
        return canonical(self.build(ref).model_dump(mode='json'))+'\n'

    def next_evidence(self,ref,requirement,*,already_present=()):
        reference,snapshot=self._check(ref,'source_link_next_evidence')
        if requirement not in REQUIREMENTS: raise ValueError('unsupported evidence requirement')
        family,kind=REQUIREMENTS[requirement]
        rows=self.index.db.execute('''SELECT DISTINCT r.id,r.body FROM records r JOIN links l ON r.id=l.record_id
            WHERE l.ref_id=? AND l.relation=? AND r.family=? ORDER BY r.id''',(ref,RELATION,family))
        targets=[]; partial=[]; unsupported=[]
        for rid,body in rows:
            if rid in already_present: continue
            o=json.loads(body)
            if o['observation_type']==kind and o['disposition']!='UNSUPPORTED':
                targets.append(rid)
                if o['disposition']=='PARTIAL': partial.append(rid)
            else: unsupported.append(rid)
        status=self.index.reference_status(ref)['status']
        if status=='CONFLICTING': state='UNRESOLVED'
        elif targets: state='AVAILABLE_VIA_SOURCE_LINK'
        elif unsupported: state='SOURCE_COLLECTED_BUT_UNSUPPORTED'
        else:
            self.prepare_inventory()
            collected=self._inventory.get((reference.scope.sensor,reference.scope.capture,family),{})
            if not collected: state='SOURCE_NOT_COLLECTED'
            elif not collected.get(kind): state='SOURCE_COLLECTED_BUT_UNSUPPORTED'
            else: state='UNRESOLVED'
        return dict(version=VERSION,requirement=requirement,connection_reference=ref,snapshot=snapshot,state=state,
            source_record_ids=targets,partial_record_ids=partial,unsupported_record_ids=unsupported,
            limitation='mechanical availability only; no utility, causal or outcome assertion')

    def validate_claim(self,claim: AssociationClaim):
        if claim.predicate!='SENSOR_REPORTED_ASSOCIATION_WITH_ZEEK_CONNECTION': return False
        try:
            require_relation('connection_claims',claim.relation)
            r,_=self._check(claim.connection_reference,'connection_claims')
            o=self.index.get(claim.source_record_id)
        except (KeyError,ValueError): return False
        return (o.observation_type==claim.source_type and o.raw.scope==r.scope and o.original_fields.get('uid')==r.source_identifier
            and bool(self.index.db.execute('SELECT 1 FROM links WHERE record_id=? AND ref_id=? AND relation=? AND field=?',
                (o.source_record_id,r.reference_id,RELATION,'uid')).fetchone()))

    def claims(self,ref):
        self._check(ref,'connection_claims')
        for o in self.records(ref):
            yield AssociationClaim(predicate='SENSOR_REPORTED_ASSOCIATION_WITH_ZEEK_CONNECTION',source_record_id=o.source_record_id,
                source_type=o.observation_type,connection_reference=ref)
