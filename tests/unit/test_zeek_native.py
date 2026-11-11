"""Independently specified synthetic Zeek 8.0.6 contracts; no capture values."""
import hashlib
import json
from pathlib import Path
import pytest
from evidence_first_soc.zeek_native.layer import (
    Scope, SourceIndex, normalize, read_records, trace_raw, validate_claim, identity)
from evidence_first_soc.zeek_native.contract import INCIDENT_RELATION_WHITELIST, TIME_MEANINGS

SCOPE = Scope(sensor='synthetic-sensor', capture='synthetic-capture')


def obs(family='dns', uid='C-example', scope=SCOPE, line=1, **fields):
    value = {'ts': 1.25, 'uid':uid, 'id.orig_h':'192.0.2.1', 'id.orig_p':12345,
        'id.resp_h':'2001:db8::2', 'id.resp_p':53, **fields}
    if uid is None: del value['uid']
    raw = (json.dumps(value)+'\n').encode()
    return normalize(raw, scope=scope, family=family, source_file=family+'.log',
        file_sha256='a'*64, offset=line*500, line=line)


@pytest.fixture
def index(tmp_path):
    i=SourceIndex(tmp_path/'index.sqlite')
    yield i
    i.close()


def all_ids(index, uid='C-example', limit=2):
    cursor=None; ids=[]
    while True:
        page=index.connection(SCOPE,uid,limit=limit,cursor=cursor)
        ids.extend(x.source_record_id for x in page['records'])
        cursor=page['cursor']
        if not cursor: return ids


def test_many_dns_transactions_and_cross_family_batches(index):
    rows=[obs(line=i,trans_id=i,query='example.test') for i in range(1,18)]
    conn=obs('conn')
    index.add(rows[:5]); index.add([conn]); index.add(rows[5:]); index.finish()
    assert len(set(all_ids(index)))==18
    assert index.db.execute('SELECT count(*) FROM refs').fetchone()[0]==1
    assert index.db.execute('SELECT count(*) FROM links').fetchone()[0]==18
    assert index.connection(SCOPE,'C-example')['status']=='RESOLVED'
    reference=index.reference(identity('zeek_connection',SCOPE.model_dump(),'C-example'))
    assert reference.kind=='ZEEK_CONNECTION' and reference.scope==SCOPE
    assert reference.source_identifier=='C-example'


def test_scopes_never_merge(index):
    rows=[obs(),obs(scope=Scope(sensor='other',capture=SCOPE.capture)),obs(scope=Scope(sensor=SCOPE.sensor,capture='other'))]
    index.add(rows); index.finish()
    assert len(all_ids(index))==1
    assert index.db.execute('SELECT count(*) FROM refs').fetchone()[0]==3


def test_missing_uid_preserves_observation(index):
    row=obs(uid=None); index.add([row]); index.finish()
    assert index.get(row.source_record_id)==row
    assert 'SOURCE_CONNECTION_LINK_UNAVAILABLE' in row.diagnostics
    assert index.db.execute('SELECT count(*) FROM refs').fetchone()[0]==0


def test_conflicting_endpoints_retained_and_flagged(index):
    rows=[obs('conn'),obs(**{'id.orig_h':'192.0.2.9'})]
    index.add(rows); index.finish()
    page=index.connection(SCOPE,'C-example')
    assert page['status']=='CONFLICTING'
    assert page['conflicting_fields']==['id.orig_h']
    assert len(page['records'])==2


def test_roles_ipv6_and_site_classification():
    row=obs('conn',local_orig=True,local_resp=False,**{'id.orig_h':'2001:0db8:0:0::1'})
    assert [(e.role,e.address,e.ip_version) for e in row.endpoints]==[
        ('originator','2001:0db8:0:0::1',6),('responder','2001:db8::2',6)]
    assert row.facts['local_orig'].value is True
    assert all(e.entity_type=='IP_ADDRESS' for e in row.endpoints)


@pytest.mark.parametrize('family,kind',[
 ('conn','connection_summary'),('dns','dns_transaction'),('ssl','tls_handshake_observation'),
 ('http','http_transaction'),('files','file_analysis_observation'),('quic','quic_protocol_observation')])
def test_protocol_types(family,kind):
    assert obs(family).observation_type==kind


@pytest.mark.parametrize('family,predicate,fields',[
 ('ssl','FILE_TRANSFER_COMPLETED',{'established':True}),
 ('files','ENDPOINT_FILE_CREATED',{'fuid':'F-example','seen_bytes':12}),
 ('http','AUTHORIZED',{'status_code':200}),('dns','BENIGN',{'rcode':0})])
def test_reference_existence_not_semantic_support(index,family,predicate,fields):
    row=obs(family,**fields); index.add([row]); index.finish()
    assert not validate_claim(index,record_id=row.source_record_id,predicate=predicate,
        source_type=row.observation_type,entity_id=row.source_record_id)


def test_claim_requires_predicate_type_and_binding(index):
    row=obs('ssl',established=True); index.add([row]); index.finish()
    args=dict(record_id=row.source_record_id,predicate='SENSOR_REPORTED_FIELD',
        source_type='tls_handshake_observation',entity_id=row.source_record_id,field='established',value=True)
    assert validate_claim(index,**args)
    for mutation in [dict(value=False),dict(value=1),dict(source_type='http_transaction'),
                     dict(entity_id='different'),dict(field='completed')]:
        assert not validate_claim(index,**(args|mutation))
    endpoint=row.endpoints[1]
    args.update(predicate='SENSOR_REPORTED_ENDPOINT',field=endpoint.source_field,
                entity_id=endpoint.entity_id,value=endpoint.address)
    assert validate_claim(index,**args)
    assert not validate_claim(index,**(args|{'field':'id.orig_h'}))


def test_exact_numeric_timestamp_and_family_meaning():
    raw=b'{"ts":1.230000e+3,"uid":"C-synthetic"}\n'
    rows=[normalize(raw,scope=SCOPE,family=f,source_file=f+'.log',file_sha256='b'*64,offset=0,line=1)
          for f in ('conn','dns','ssl','http','files','quic')]
    assert all(r.timestamp_numeric=='1.230000e+3' for r in rows)
    assert len({r.timestamp_meaning for r in rows})==6
    assert TIME_MEANINGS['http']=='request time'
    assert TIME_MEANINGS['files']=='file first seen'


def test_unknown_missing_unsupported():
    row=obs('dns',future_extension={'k':'v'},ts=None)
    assert row.unmapped_fields=={'future_extension':{'k':'v'}}
    assert row.disposition=='PARTIAL' and 'ts' not in row.facts
    assert obs('newfamily').disposition=='UNSUPPORTED'
    assert obs('x509',fingerprint='cert-example').disposition=='PARTIAL'


def test_raw_byte_trace_and_occurrences(tmp_path):
    path=tmp_path/'dns.log'; raw=b'{"ts":2,"query":"example.test"}\r\n'
    path.write_bytes(raw+raw)
    rows=list(read_records(path,SCOPE))
    assert rows[0].source_record_id!=rows[1].source_record_id
    assert [r.raw.byte_offset for r in rows]==[0,len(raw)]
    assert all(trace_raw(r,tmp_path)==raw for r in rows)
    path.write_bytes(raw.replace(b'2',b'3')+raw)
    with pytest.raises(ValueError,match='content changed'): trace_raw(rows[1],tmp_path)


def test_deterministic_rebuild_and_pagination(tmp_path):
    rows=[obs(line=i) for i in range(1,10)]+[obs('conn')]
    hashes=[]
    for n, ordered in enumerate((rows,list(reversed(rows)))):
        i=SourceIndex(tmp_path/f'{n}.sqlite')
        for offset in range(0,len(rows),n+1): i.add(ordered[offset:offset+n+1])
        hashes.append(i.finish())
        assert all_ids(i,limit=1)==all_ids(i,limit=7)
        i.close()
    assert hashes[0]==hashes[1]


def test_namespaces_explicit_file_certificate_links(index):
    rows=[obs('http',orig_fuids=['same'],resp_fuids=['same']),obs('files',fuid='same'),
          obs('ssl',cert_chain_fps=['same']),obs('x509',fingerprint='same')]
    index.add(rows); index.finish()
    kinds={x[0] for x in index.db.execute('SELECT kind FROM refs')}
    assert kinds=={'ZEEK_CONNECTION','ZEEK_FILE','ZEEK_CERTIFICATE'}
    ref=identity('zeek_file',SCOPE.model_dump(),'same')
    assert len(index.page(ref)['records'])==2
    assert index.page(ref)['status']=='RESOLVED'
    assert index.db.execute("SELECT count(*) FROM links WHERE relation='HTTP_REFERENCES_ZEEK_FILE'").fetchone()[0]==2


def test_old_version_fields_do_not_link(index):
    row=obs('ssl',cert_chain_fuids=['F-old'],conn_uids=['C-old'])
    index.add([row]); index.finish()
    assert set(row.unmapped_fields)=={'cert_chain_fuids','conn_uids'}
    assert index.db.execute('SELECT count(*) FROM refs').fetchone()[0]==1


def test_unresolved_and_stale_cursor(index):
    index.add([obs(line=1),obs(line=2)]); index.finish()
    page=index.connection(SCOPE,'C-example',limit=1)
    assert page['status']=='UNRESOLVED'
    index.add([obs('conn')])
    with pytest.raises(ValueError,match='finalize'): index.connection(SCOPE,'C-example')
    index.finish()
    with pytest.raises(ValueError,match='stale'): index.connection(SCOPE,'C-example',cursor=page['cursor'])


def test_incident_consumers_not_whitelisted():
    assert INCIDENT_RELATION_WHITELIST==()


@pytest.mark.parametrize('raw',[b'[]',b'{"ts":NaN}',b'{"ts":1,"ts":2}'])
def test_invalid_json_rejected(raw):
    with pytest.raises(ValueError):
        normalize(raw,scope=SCOPE,family='conn',source_file='conn.log',file_sha256='b'*64,offset=0,line=1)


def test_reference_claim_binds_family_field_and_entity(index):
    row=obs('http',resp_fuids=['F-one','F-two']); index.add([row]); index.finish()
    ref=identity('zeek_file',SCOPE.model_dump(),'F-two')
    args=dict(record_id=row.source_record_id,predicate='SENSOR_REPORTED_REFERENCE',
        source_type='http_transaction',field='resp_fuids',value='F-two',entity_id=ref)
    assert validate_claim(index,**args)
    for mutation in [dict(field='orig_fuids'),dict(value='F-one'),dict(entity_id=row.source_record_id),dict(source_type='file_analysis_observation')]:
        assert not validate_claim(index,**(args|mutation))


def test_historical_applicability_missing_image(store,tmp_path):
    from evidence_first_soc.ingest import ingest_file
    from evidence_first_soc.ingest.adapters import normalize as legacy_normalize
    from evidence_first_soc.routing.sigma import load_rules,evaluate
    path=tmp_path/'legacy.jsonl'
    path.write_text(json.dumps({'ts':1,'uid':'C-synthetic','id.orig_h':'192.0.2.1',
        'id.resp_h':'192.0.2.2','id.resp_p':443})+'\n'+json.dumps({'ts':2,'query':'example.test'})+'\n')
    events=[legacy_normalize(r,store.read_raw(r.raw_record_id)) for r in ingest_file(path,'zeek','synthetic',store)]
    rule=next(r for r in load_rules() if r.category=='network_connection')
    applicable,outside=[evaluate(rule,e) for e in events]
    assert applicable.state.value=='INDETERMINATE_MISSING_FIELD'
    assert applicable.unavailable_fields==['Image']
    assert outside.state.value=='NO_MATCH' and not outside.unavailable_fields
    assert outside.reason=='category outside rule scope'
