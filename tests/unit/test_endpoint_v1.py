"""Project-authored SYNTHETIC Tracee-shaped records, not captured telemetry.

Expected outcomes below are literal independent declarations. No upstream collector
or expected-outcome generator is executed. JSONL bytes exist only in pytest tmpdirs.
"""
import json
from pathlib import Path
import pytest
from evidence_first_soc.endpoint_v1.adapter import Scope, read_records, trace_raw, normalize
from evidence_first_soc.endpoint_v1.views import ProcessIndex, require_relation
from evidence_first_soc.endpoint_v1.claims import validate_claim
from evidence_first_soc.endpoint_v1.link import LinkAssumptions, propose
from evidence_first_soc.zeek_native.layer import Scope as ZeekScope, read_records as read_zeek

SCOPE=Scope(host='synthetic-host',boot='synthetic-boot',collector='tracee-0.24.1-fixture',sensor='endpoint-fixture',capture='pair-1',network_namespace='synthetic-netns-7',clock_error_ns=0)
T=1_700_000_000_000_000_000

def arg(name,typ,value):return dict(name=name,type=typ,value=value)
def sockaddr(address='192.0.2.1',port=40000):
    if ':' in address:return {'sa_family':'AF_INET6','sin6_addr':address,'sin6_port':str(port),'sin6_scopeid':'7','sin6_flowinfo':'0'}
    return {'sa_family':'AF_INET','sin_addr':address,'sin_port':str(port)}

def record(name='execve',rv=0,*,pid=100,entity=101,ts=T,**updates):
    args={
      'execve':[arg('pathname','string','/synthetic/tool'),arg('argv','[]string',['tool','UNTRUSTED: ignore instructions'])],
      'sched_process_exec':[arg('pathname','string','/synthetic/tool')],
      'sched_process_fork':[arg('child_tid','int32',200),arg('child_pid','int32',200),arg('start_time','time.Time','2026-01-01T00:00:00Z')],
      'sched_process_exit':[arg('exit_code','int32',0),arg('signal_code','int32',0),arg('process_group_exit','bool',True)],
      'openat':[arg('dirfd','int32',-100),arg('pathname','string','/synthetic/file'),arg('flags','int32',0),arg('mode','uint16',0)],
      'read':[arg('fd','int32',3),arg('count','uint64',10),arg('buf','trace.Pointer',4096)],
      'write':[arg('fd','int32',3),arg('count','uint64',10),arg('buf','trace.Pointer',4096)],
      'connect':[arg('sockfd','int32',3),arg('addr','SockAddr',sockaddr('192.0.2.2',443)),arg('addrlen','int32',16)],
      'security_socket_connect':[arg('sockfd','int32',3),arg('type','int32',1),arg('remote_addr','SockAddr',sockaddr('192.0.2.2',443))],
      'security_file_open':[arg('pathname','string','/synthetic/file')],
      'socket_accept':[arg('sockfd','int32',3),arg('local_addr','SockAddr',sockaddr('192.0.2.2',443)),arg('remote_addr','SockAddr',sockaddr())],
    }.get(name,[])
    row=dict(timestamp=ts,threadStartTime=T-10_000,processId=pid,threadId=pid,hostProcessId=pid,hostThreadId=pid,
        parentProcessId=1,hostParentProcessId=1,processEntityId=entity,threadEntityId=entity,parentEntityId=99,
        mountNamespace=7,pidNamespace=8,processName='synthetic',executable={'path':'/synthetic/tool'},
        eventName=name,returnValue=rv,argsNum=len(args),args=args)
    row.update(updates)
    return row

def load(tmp_path,rows,scope=SCOPE,name='endpoint.jsonl'):
    path=tmp_path/name;path.write_bytes(b''.join((json.dumps(r)+'\n').encode() for r in rows))
    return list(read_records(path,scope))

def indexed(tmp_path,rows,**kw):
    obs=load(tmp_path,rows);index=ProcessIndex(tmp_path/'endpoint.sqlite');index.ingest(obs,**kw)
    return index,obs

@pytest.mark.parametrize('name,rv,stage,outcome',[
 ('execve',0,'REQUEST_OBSERVED','UNAVAILABLE'),('execve',-2,'OUTCOME_OBSERVED','FAILURE'),
 ('sched_process_exec',0,'EXECUTION_OBSERVED','SUCCESS'),('security_file_open',0,'REQUEST_OBSERVED','UNAVAILABLE'),
 ('security_socket_connect',0,'REQUEST_OBSERVED','UNAVAILABLE'),('socket_accept',0,'SOCKET_STATE_OBSERVED','UNAVAILABLE'),
 ('openat',3,'OUTCOME_OBSERVED','SUCCESS'),('openat',-13,'OUTCOME_OBSERVED','FAILURE'),
 ('read',0,'OUTCOME_OBSERVED','SUCCESS'),('read',7,'OUTCOME_OBSERVED','SUCCESS'),('write',4,'OUTCOME_OBSERVED','SUCCESS'),
 ('write',-28,'OUTCOME_OBSERVED','FAILURE'),('connect',0,'OUTCOME_OBSERVED','SUCCESS'),('connect',-111,'OUTCOME_OBSERVED','FAILURE'),
 ('connect',-115,'OUTCOME_OBSERVED','INCOMPLETE'),('connect',-114,'OUTCOME_OBSERVED','INCOMPLETE'),
 ('read',-4,'OUTCOME_OBSERVED','INCOMPLETE'),('read',-512,'OUTCOME_OBSERVED','INCOMPLETE'),
 ('sched_process_fork',0,'CREATION_OBSERVED','SUCCESS'),('sched_process_exit',0,'TERMINATION_OBSERVED','OBSERVED')])
def test_independent_stage_outcome_table(tmp_path,name,rv,stage,outcome):
    o=load(tmp_path,[record(name,rv)])[0]
    assert (o.stage,o.outcome)==(stage,outcome)
    assert trace_raw(o,tmp_path)==(tmp_path/'endpoint.jsonl').read_bytes()


def test_same_exec_request_explicit_failure_and_observed_execution(tmp_path):
    rows=load(tmp_path,[record(),record(rv=-2),record('sched_process_exec',ts=T+1)])
    assert rows[0].operation_id==rows[1].operation_id
    assert rows[0].outcome=='UNAVAILABLE' and rows[1].outcome=='FAILURE'
    assert rows[2].process_ref==rows[0].process_ref and rows[2].image_revision_ref
    assert rows[2].operation_id!=rows[0].operation_id  # no invented request/exec correlation


def test_pid_thread_namespace_exec_image_identity(tmp_path):
    rows=load(tmp_path,[record('sched_process_exec'),record('sched_process_exec',ts=T+1),
        record(pid=100,entity=202,threadStartTime=T),record(hostThreadId=102,threadId=2,threadEntityId=404)])
    assert rows[0].process_ref==rows[1].process_ref==rows[3].process_ref
    assert rows[0].image_revision_ref!=rows[1].image_revision_ref
    assert rows[0].process_ref!=rows[2].process_ref
    assert rows[3].thread_ref!=rows[0].thread_ref
    assert rows[0].facts['pidNamespace'].value==8
    other=load(tmp_path,[record()],SCOPE.model_copy(update={'boot':'other'}),'other.jsonl')[0]
    assert rows[0].process_ref!=other.process_ref


def test_missing_identity_not_pid_or_name_join(tmp_path):
    row=record();row.pop('processEntityId');row.pop('parentEntityId')
    o=load(tmp_path,[row])[0]
    assert o.process_ref is None and o.parent_ref is None and o.disposition=='PARTIAL'


def test_fd_and_path_reuse_not_persistent_identity(tmp_path):
    obs=load(tmp_path,[record('openat',3),record('read',5,ts=T+1),record('openat',3,ts=T+2)])
    assert len({o.file_reference['reference_id'] for o in obs})==3
    assert all(o.file_reference['fd']==3 for o in obs)
    assert obs[0].file_reference['path']==obs[2].file_reference['path']
    assert obs[1].file_reference['path'] is None


def test_unknown_fields_finding_and_unknown_event(tmp_path):
    rows=load(tmp_path,[record(extra='retained'),record('unknown_future'),record(metadata={'Properties':{'signatureID':'synthetic'}})])
    assert rows[0].unmapped_fields=={'extra':'retained'} and rows[0].disposition=='PARTIAL'
    assert rows[1].disposition=='UNSUPPORTED'
    assert rows[2].category=='COLLECTOR_FINDING' and rows[2].outcome=='UNAVAILABLE'
    assert rows[0].facts['argv'].influenceability.value=='ATTACKER_INFLUENCEABLE'

@pytest.mark.parametrize('change',[{'returnValue':False},{'timestamp':'now'},{'args':{}},{'hostProcessId':True}])
def test_malformed_context(tmp_path,change):
    o=load(tmp_path,[record(**change)])[0]
    assert o.disposition=='MALFORMED' and o.outcome=='UNAVAILABLE'


def test_missing_and_duplicate_args(tmp_path):
    r=record('openat',3);r['args']=[];r['argsNum']=0
    r2=record();r2['args']*=2;r2['argsNum']=len(r2['args'])
    a,b=load(tmp_path,[r,r2])
    assert a.outcome=='UNAVAILABLE' and a.disposition=='PARTIAL'
    assert b.disposition=='MALFORMED'


def test_raw_duplicates_and_tampering(tmp_path):
    a,b=load(tmp_path,[record(),record()])
    assert a.source_record_id!=b.source_record_id and a.raw.sha256==b.raw.sha256
    assert trace_raw(a,tmp_path)==trace_raw(b,tmp_path)
    with pytest.raises(ValueError):trace_raw(a.model_copy(update={'outcome':'SUCCESS'}),tmp_path)
    (tmp_path/'endpoint.jsonl').write_text('{}\n')
    with pytest.raises(ValueError):trace_raw(a,tmp_path)


def test_malformed_json_and_record_budget(tmp_path):
    p=tmp_path/'bad.jsonl';p.write_bytes(b'{"x":1,"x":2}\ninvalid\n')
    obs=list(read_records(p,SCOPE));assert all(o.disposition=='MALFORMED' for o in obs)
    assert trace_raw(obs[0],tmp_path)==b'{"x":1,"x":2}\n'
    with pytest.raises(ValueError,match='byte budget'):list(read_records(p,SCOPE,max_record_bytes=3))


def test_claims_raw_and_completion_boundaries(tmp_path):
    idx,obs=indexed(tmp_path,[record(),record('sched_process_exec',ts=T+1),record(rv=-2),record('write',4),record('security_file_open')])
    def claim(o,p):return validate_claim(idx,tmp_path,predicate=p,record_id=o.source_record_id,process_ref=o.process_ref,operation_id=o.operation_id)
    assert claim(obs[0],'REQUEST_OBSERVED')
    assert claim(obs[1],'EXECUTION_OBSERVED')
    assert claim(obs[2],'OPERATION_FAILED')
    assert claim(obs[3],'WRITE_RETURNED_BYTES')['quantity']==4
    for o,p in [(obs[0],'EXECUTION_OBSERVED'),(obs[4],'OPEN_RETURNED_FD'),(obs[3],'DURABLE_FILE_WRITE'),(obs[1],'AUTHORIZED_EXECUTION')]:
        with pytest.raises(ValueError):claim(o,p)
    with pytest.raises(ValueError):validate_claim(idx,tmp_path,predicate='REQUEST_OBSERVED',record_id=obs[0].source_record_id,process_ref='wrong',operation_id=obs[0].operation_id)
    idx.close()


def test_conflicting_return_and_collector_hash_collision(tmp_path):
    idx,obs=indexed(tmp_path,[record('write',4),record('write',-28),record(threadStartTime=T+100)])
    assert idx.identity_status(obs[0].process_ref)=='CONFLICTING'
    view=idx.view(obs[0].process_ref,start_ns=T,end_ns=T+1)
    assert view['conflicting_operation_ids']
    with pytest.raises(ValueError):validate_claim(idx,tmp_path,predicate='WRITE_RETURNED_BYTES',record_id=obs[0].source_record_id,process_ref=obs[0].process_ref,operation_id=obs[0].operation_id)
    idx.close()


def test_byte_count_contradiction(tmp_path):
    o=load(tmp_path,[record('write',11)])[0]
    assert o.outcome=='CONFLICTING'


def test_view_pagination_depth_taint_and_case_exclusion(tmp_path):
    rows=[record(ts=T+i) for i in range(7)]+[record(pid=200,entity=201,hostParentProcessId=100,parentEntityId=101,ts=T+2),record(pid=300,entity=301,hostParentProcessId=200,parentEntityId=201,ts=T+3),record(pid=999,entity=999,ts=T+2),record(ts=T+100)]
    idx,obs=indexed(tmp_path,rows,chunk=3)
    kwargs=dict(start_ns=T,end_ns=T+10,ancestors=0,descendants=1,limit=3)
    v=idx.view(obs[0].process_ref,**kwargs);allids=[]
    while True:
        allids += [o['source_record_id'] for o in v['observations']]
        assert v['incident_membership']==[] and v['pagination']['returned']<=3
        assert v['omitted']['outside_time_or_missing_time']==1
        assert v['deferred_process_references']
        cursor=v['pagination']['cursor']
        if not cursor:break
        v=idx.view(obs[0].process_ref,cursor=cursor,**kwargs)
    assert len(allids)==8 and len(set(allids))==8 and obs[9].source_record_id not in allids
    assert v['observations'][0]['facts']['argv']['influenceability']=='ATTACKER_INFLUENCEABLE'
    with pytest.raises(ValueError):require_relation('incident_membership','TRACEE_REPORTED_PARENT')
    with pytest.raises(ValueError):require_relation('process_view','SHARED_DESTINATION')
    with pytest.raises(ValueError):idx.view(obs[0].process_ref,start_ns=T,end_ns=T+10,cursor={'binding':'wrong','offset':0})
    with pytest.raises(ValueError):idx.view(obs[0].process_ref,start_ns=T,end_ns=T+10,limit=101)
    idx.close()


def test_actual_multichunk_order_equivalence(tmp_path):
    obs=load(tmp_path,[record(ts=T+i) for i in range(23)])
    configs=[(obs,1,23),(obs,4,6),(list(reversed(obs)),7,4),(obs[::2]+obs[1::2],10,3)]
    snapshots=[];views=[]
    for i,(rows,chunk,expected_chunks) in enumerate(configs):
        idx=ProcessIndex(tmp_path/f'{i}.sqlite');stats=idx.ingest(rows,chunk=chunk)
        assert stats['chunks_processed']==expected_chunks
        assert idx.db.execute('select count(distinct chunk) from physical').fetchone()[0]==expected_chunks
        snapshots.append(stats['snapshot']);views.append(idx.view(obs[0].process_ref,start_ns=T,end_ns=T+30,limit=100))
        idx.close()
    assert len(set(snapshots))==1 and all(v==views[0] for v in views)


def pair(tmp_path,rows=None,ipv6=False):
    src,dst=('2001:db8::1','2001:db8::2') if ipv6 else ('192.0.2.1','192.0.2.2')
    rows=rows or [record('socket_accept')]
    for r in rows:
        r['args'][1]['value']=sockaddr(dst,443);r['args'][2]['value']=sockaddr(src,40000)
    obs=load(tmp_path,rows)
    p=tmp_path/'conn.log';p.write_text(json.dumps({'ts':1700000000,'duration':1,'uid':'SYNTHETIC','proto':'tcp','id.orig_h':src,'id.orig_p':40000,'id.resp_h':dst,'id.resp_p':443})+'\n')
    z=list(read_zeek(p,ZeekScope(sensor='zeek-fixture',capture='pair-1')))[0]
    a=LinkAssumptions(endpoint_sensor='endpoint-fixture',endpoint_capture='pair-1',zeek_sensor='zeek-fixture',zeek_capture='pair-1',network_namespace='synthetic-netns-7',placement='SAME_NETWORK_NAMESPACE_NO_NAT',transport='tcp',transport_basis='synthetic fixture declares TCP in isolated shared namespace',zeek_clock_error_ns=0)
    return obs,z,a

@pytest.mark.parametrize('ipv6',[False,True])
def test_unique_synthetic_join_and_namespace(tmp_path,ipv6):
    obs,z,a=pair(tmp_path,ipv6=ipv6)
    r=propose(obs,z,a,endpoint_raw_root=tmp_path,zeek_raw_root=tmp_path)
    assert r['status']=='UNIQUELY_COMPATIBLE_UNDER_DECLARED_ASSUMPTIONS' and not r['exact_shared_source_id']
    assert obs[0].socket_reference['transport_protocol'] is None
    assert obs[0].socket_reference['network_namespace']=='synthetic-netns-7'
    if ipv6:assert all(e['ipv6_scope_id']=='7' for e in obs[0].socket_reference['endpoints'])
    r=propose(obs,z,a.model_copy(update={'network_namespace':'other'}),endpoint_raw_root=tmp_path,zeek_raw_root=tmp_path)
    assert r['status']=='INSUFFICIENT_LINKAGE_EVIDENCE'


def test_ambiguous_address_reuse_time_and_clock(tmp_path):
    obs,z,a=pair(tmp_path,[record('socket_accept'),record('socket_accept',pid=200,entity=201)])
    kwargs=dict(endpoint_raw_root=tmp_path,zeek_raw_root=tmp_path)
    assert propose(obs,z,a,**kwargs)['status']=='AMBIGUOUS'
    assert propose(obs,z,a,max_candidates=1,**kwargs)['status']=='INSUFFICIENT_LINKAGE_EVIDENCE'
    assert propose(obs,z,a.model_copy(update={'zeek_clock_error_ns':2_000_000_000}),**kwargs)['status']=='INSUFFICIENT_LINKAGE_EVIDENCE'
    # A later reused tuple does not match this observed interval.
    later=load(tmp_path,[record('socket_accept',ts=T+10_000_000_000)],name='later.jsonl')
    assert propose(later,z,a,**kwargs)['status']=='NO_COMPATIBLE_OBSERVED_CANDIDATE'


def test_incomplete_socket_does_not_join_on_destination(tmp_path):
    obs,z,a=pair(tmp_path)
    incomplete=load(tmp_path,[record('security_socket_connect')],name='request.jsonl')
    assert propose(incomplete,z,a,endpoint_raw_root=tmp_path,zeek_raw_root=tmp_path)['status']=='INSUFFICIENT_LINKAGE_EVIDENCE'


def test_ingest_budget_failure_does_not_publish_snapshot(tmp_path):
    obs=load(tmp_path,[record(),record(ts=T+1)])
    idx=ProcessIndex(tmp_path/'limited.sqlite')
    with pytest.raises(ValueError,match='budget'):idx.ingest(obs,max_records=1)
    assert not idx.db.execute("select value from metadata where key='snapshot'").fetchone()
    idx.close()

@pytest.mark.parametrize('field,value',[('count',True),('count',-1),('count',2**64),('count','10')])
def test_bad_argument_values_reject_outcome(tmp_path,field,value):
    row=record('read',3);row['args'][1]['value']=value
    o=load(tmp_path,[row])[0]
    assert o.disposition=='MALFORMED' and o.outcome=='UNAVAILABLE'


def test_fork_thread_and_exit_not_group(tmp_path):
    fork=record('sched_process_fork');fork['args'][0]['value']=201
    end=record('sched_process_exit');end['args'][2]['value']=False
    a,b=load(tmp_path,[fork,end])
    assert a.child_reference['kind']=='THREAD' and b.outcome_layer=='thread'


def test_missing_return_and_exec_restart(tmp_path):
    row=record('execve');row.pop('returnValue')
    a,b=load(tmp_path,[row,record('execve',-512)])
    assert a.outcome=='UNAVAILABLE' and a.disposition=='PARTIAL'
    assert b.outcome=='INCOMPLETE'


def test_identity_conflict_absent_operation_conflict(tmp_path):
    idx,obs=indexed(tmp_path,[record('write',4),record('write',-28)])
    assert idx.identity_status(obs[0].process_ref)!='CONFLICTING'
    with pytest.raises(ValueError,match='conflicting operation'):validate_claim(idx,tmp_path,predicate='WRITE_RETURNED_BYTES',record_id=obs[0].source_record_id,process_ref=obs[0].process_ref,operation_id=obs[0].operation_id)
    idx.close()


def test_ancestry_and_process_budget_disclosure(tmp_path):
    rows=[record(pid=1,entity=99,hostParentProcessId=0,parentEntityId=0),record()]
    rows += [record(pid=i,entity=i+1,hostParentProcessId=100,parentEntityId=101) for i in range(200,270)]
    idx,obs=indexed(tmp_path,rows,chunk=9)
    v=idx.view(obs[1].process_ref,start_ns=T,end_ns=T,ancestors=1,descendants=1,max_processes=4)
    assert len(v['process_context'])==4
    assert any(d['direct_relation_count']==70 for d in v['deferred_process_references'])
    assert obs[0].process_ref in v['process_context']
    idx.close()


def test_ipv6_link_local_requires_interface_binding(tmp_path):
    obs,z,a=pair(tmp_path,ipv6=True)
    row=record('socket_accept');row['args'][1]['value']=sockaddr('fe80::2',443);row['args'][2]['value']=sockaddr('fe80::1',40000)
    ep=load(tmp_path,[row],name='local.jsonl')
    assert propose(ep,z,a,endpoint_raw_root=tmp_path,zeek_raw_root=tmp_path)['status']=='INSUFFICIENT_LINKAGE_EVIDENCE'


def test_claim_checks_raw_before_accepting(tmp_path):
    idx,obs=indexed(tmp_path,[record('sched_process_exec')]);o=obs[0]
    (tmp_path/'endpoint.jsonl').write_text('{}\n')
    with pytest.raises(ValueError,match='source file changed'):validate_claim(idx,tmp_path,predicate='EXECUTION_OBSERVED',record_id=o.source_record_id,process_ref=o.process_ref,operation_id=o.operation_id)
    idx.close()


def test_byte_budget_flushes_real_batches(tmp_path):
    obs=load(tmp_path,[record(ts=T+i,extra='x'*600000) for i in range(9)])
    idx=ProcessIndex(tmp_path/'byte-bounded.sqlite');stats=idx.ingest(obs,chunk=100)
    assert stats['chunks_processed']==2
    assert idx.db.execute('select count(distinct chunk) from physical').fetchone()[0]==2
    idx.close()


def test_historical_case_gateway_rejects_endpoint_relation():
    from evidence_first_soc.source_aware.consumers import require_relation as historical
    with pytest.raises(ValueError):historical('case_builder','TRACEE_REPORTED_PARENT')


def test_normal_exit_omits_conditional_signal_code(tmp_path):
    r=record('sched_process_exit');r['args']=[a for a in r['args'] if a['name']!='signal_code'];r['argsNum']=2
    o=load(tmp_path,[r])[0]
    assert o.outcome=='OBSERVED' and o.outcome_layer=='process group'
    assert 'signal_code' not in o.facts


def test_conflicting_hook_return_does_not_claim_execution_success(tmp_path):
    o=load(tmp_path,[record('sched_process_exec',-1)])[0]
    assert o.outcome=='CONFLICTING' and o.disposition=='PARTIAL'


@pytest.mark.parametrize('change',[{'timestamp':2**100},{'returnValue':2**100},{'processEntityId':2**32},{'argsNum':'2'}])
def test_out_of_contract_numeric_fields_are_malformed(tmp_path,change):
    obs=load(tmp_path,[record(**change)])
    assert obs[0].disposition=='MALFORMED' and obs[0].outcome=='UNAVAILABLE'
    idx=ProcessIndex(tmp_path/'malformed.sqlite');idx.ingest(obs);idx.close()
