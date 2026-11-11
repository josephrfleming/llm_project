"""Narrow Tracee v0.24.1 JSON adapter. Generic zero is NEVER a universal success.

Raw occurrence binding follows zeek_native's streamed file/offset/hash mechanism;
its historical models and normalizer are deliberately not extended.
"""
import hashlib
import ipaddress
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Literal
from pydantic import Field
from evidence_first_soc.ir import Typed, Fact, Influence
from evidence_first_soc.zeek_native.layer import canonical, digest, identity, strict_object

VERSION = 'endpoint-outcome-evidence/1.0.0'
REVISION = 'b40e7f3f89ade93b7f480b9007ab8aafeb978472'
# This narrow profile uses unparsed numeric syscall arguments (no symbolic flag parsing).
FIELDS = {
    'execve': {'pathname': 'string', 'argv': '[]string', 'envp': '[]string'},
    'sched_process_exec': dict(cmdpath='string', pathname='string', dev='uint32', inode='uint64',
        ctime='uint64', inode_mode='uint16', interpreter_pathname='string', interpreter_dev='uint32',
        interpreter_inode='uint64', interpreter_ctime='uint64', argv='[]string', interp='string',
        stdin_type='uint16', stdin_path='string', invoked_from_kernel='bool', prev_comm='string', env='[]string', pwd='string'),
    'sched_process_fork': {**{p+s:'int32' for p in ('parent_', 'child_', 'parent_process_', 'leader_')
        for s in ('tid','ns_tid','pid','ns_pid')}, **{k:'time.Time' for k in ('parent_start_time','start_time','parent_process_start_time','leader_start_time')}},
    'sched_process_exit': dict(exit_code='int32', signal_code='int32', process_group_exit='bool'),
    'openat': dict(dirfd='int32', pathname='string', flags='int32', mode='uint16'),
    'read': dict(fd='int32', buf='trace.Pointer', count='uint64'),
    'write': dict(fd='int32', buf='trace.Pointer', count='uint64'),
    'connect': dict(sockfd='int32', addr='SockAddr', addrlen='int32'),
    'security_file_open': dict(pathname='string', flags='int32', dev='uint32', inode='uint64', ctime='uint64', syscall_pathname='string'),
    'security_socket_connect': dict(sockfd='int32', type='int32', remote_addr='SockAddr'),
    'socket_accept': dict(sockfd='int32', local_addr='SockAddr', remote_addr='SockAddr'),
}
REQUIRED = {
    'execve': ('pathname',), 'sched_process_exec': ('pathname',),
    'sched_process_fork': ('child_tid','child_pid','start_time'),
    'sched_process_exit': ('exit_code','process_group_exit'),
    'openat': ('dirfd','pathname','flags','mode'), 'read': ('fd','count'), 'write': ('fd','count'),
    'connect': ('sockfd','addr'), 'security_file_open': ('pathname',),
    'security_socket_connect': ('sockfd','type','remote_addr'),
    'socket_accept': ('sockfd','local_addr','remote_addr'),
}
COMMON = frozenset(('timestamp threadStartTime processorId processId cgroupId threadId parentProcessId '
    'hostProcessId hostThreadId hostParentProcessId userId mountNamespace pidNamespace processName '
    'executable hostName containerId container kubernetes eventId eventName matchedPolicies argsNum '
    'returnValue syscall stackAddresses contextFlags threadEntityId processEntityId parentEntityId args metadata').split())

class Scope(Typed):
    host: str = Field(min_length=1)
    boot: str = Field(min_length=1)
    collector: str = Field(min_length=1)
    sensor: str = Field(min_length=1)
    capture: str = Field(min_length=1)
    # Declared collection scope, NOT a Tracee event field.
    network_namespace: str | None = None
    clock_error_ns: int | None = Field(default=None, ge=0)

class Locator(Typed):
    source_record_id: str
    scope: Scope
    source_file: str
    file_sha256: str
    byte_offset: int = Field(ge=0)
    byte_length: int = Field(gt=0)
    line: int = Field(ge=1)
    sha256: str

class Observation(Typed):
    version: Literal['endpoint-outcome-evidence/1.0.0'] = VERSION
    upstream_revision: Literal['b40e7f3f89ade93b7f480b9007ab8aafeb978472'] = REVISION
    source_record_id: str
    raw: Locator
    event_name: str | None
    disposition: Literal['SUPPORTED','PARTIAL','UNSUPPORTED','MALFORMED']
    category: Literal['SYSTEM_EVENT','COLLECTOR_FINDING','UNKNOWN']
    timestamp_ns: int | None
    timestamp_meaning: str
    process_ref: str | None
    parent_ref: str | None
    thread_ref: str | None
    image_revision_ref: str | None
    operation_id: str
    operation: str
    stage: str
    outcome: str
    outcome_layer: str | None
    return_value: int | None
    result_quantity: int | None
    file_reference: dict | None
    socket_reference: dict | None
    child_reference: dict | None
    facts: dict[str, Fact]
    original_fields: dict[str, Any]
    unmapped_fields: dict[str, Any]
    uncertainty: tuple[str, ...]
    identity_basis: str = 'scoped host PID plus collector 32-bit processEntityId; collision possible'
    trust: str = 'kernel/collector assumed truthful; strings are attacker-influenceable, not instructions'


def process_ref(scope, pid, entity):
    if type(pid) is int and pid > 0 and type(entity) is int and 0 < entity < 2**32:
        return identity('endpoint_process', scope.host, scope.boot, scope.collector, pid, entity)
    return None


def value_ok(value, typ):
    if typ.startswith(('int','uint')):
        unsigned = typ.startswith('uint'); bits=int(typ[4:] if unsigned else typ[3:])
        return type(value) is int and (0 if unsigned else -2**(bits-1)) <= value < 2**(bits if unsigned else bits-1)
    if typ == 'string': return isinstance(value,str)
    if typ == 'bool': return type(value) is bool
    if typ == '[]string': return isinstance(value,list) and all(isinstance(v,str) for v in value)
    if typ == 'SockAddr': return isinstance(value,dict) and all(isinstance(k,str) and isinstance(v,str) for k,v in value.items())
    if typ == 'trace.Pointer': return type(value) is int and value>=0 or isinstance(value,str) and value.startswith('0x')
    # The v0.24.1 decoder presents boot ns as epoch time.Time, JSON RFC3339.
    if typ == 'time.Time':
        if not isinstance(value,str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})',value): return False
        try: datetime.fromisoformat(value)
        except ValueError: return False
        return True
    return False


def endpoint(value, role):
    family=value.get('sa_family'); prefix={'AF_INET':'sin','AF_INET6':'sin6'}.get(family)
    if not prefix: return dict(role=role,address_family=family,opaque=value)
    address=ipaddress.ip_address(value[prefix+'_addr']); port=int(value[prefix+'_port'])
    if address.version != (4 if prefix=='sin' else 6) or not 0<=port<=65535: raise ValueError('invalid sockaddr')
    return dict(role=role,address_family=family,address=str(address),port=port,
        ipv6_scope_id=value.get('sin6_scopeid'),ipv6_flowinfo=value.get('sin6_flowinfo'))


def normalize(raw, *, scope, source_file, file_sha256, offset=0, line=1):
    rid=identity('endpoint_record',scope.model_dump(),source_file,file_sha256,offset,len(raw),line,digest(raw))
    loc=Locator(source_record_id=rid,scope=scope,source_file=source_file,file_sha256=file_sha256,
        byte_offset=offset,byte_length=len(raw),line=line,sha256=digest(raw))
    problems=[]; malformed=False
    try: obj=strict_object(raw)
    except (ValueError, UnicodeError): obj={};malformed=True;problems.append('INVALID_JSON_OBJECT')
    name=obj.get('eventName'); name=name if isinstance(name,str) else None
    category='COLLECTOR_FINDING' if obj.get('metadata') else 'SYSTEM_EVENT' if name in FIELDS else 'UNKNOWN'
    args={}; opaque={k:v for k,v in obj.items() if k not in COMMON}
    incoming=obj.get('args',[])
    if not isinstance(incoming,list): incoming=[];malformed=True;problems.append('ARGS_NOT_ARRAY')
    seen=set()
    for arg in incoming:
        if not isinstance(arg,dict) or not isinstance(arg.get('name'),str):
            malformed=True;problems.append('MALFORMED_ARGUMENT');continue
        key=arg['name']
        if key in seen: malformed=True;problems.append('DUPLICATE_ARGUMENT');continue
        seen.add(key); typ=FIELDS.get(name,{}).get(key)
        if typ is None: opaque['args.'+key]=arg;continue
        if arg.get('type')!=typ or not value_ok(arg.get('value'),typ):
            malformed=True;problems.append('ARGUMENT_TYPE:'+key);continue
        args[key]=arg['value']
    if 'argsNum' in obj and (type(obj['argsNum']) is not int or obj['argsNum']!=len(incoming)):
        malformed=True;problems.append('ARGUMENT_COUNT_MISMATCH')
    missing=[k for k in REQUIRED.get(name,()) if k not in args]
    problems.extend('MISSING_ARGUMENT:'+k for k in missing)
    for key in ('timestamp','threadStartTime','processorId','processId','threadId','parentProcessId','hostProcessId','hostThreadId','hostParentProcessId','userId','cgroupId','processEntityId','parentEntityId','threadEntityId','pidNamespace','mountNamespace'):
        if key in obj and (type(obj[key]) is not int or not 0<=obj[key]<2**63):
            malformed=True;problems.append('CONTEXT_TYPE:'+key)
    for key in ('processEntityId','threadEntityId','parentEntityId'):
        if key in obj and (type(obj[key]) is not int or not 0<=obj[key]<2**32):
            malformed=True;problems.append('ENTITY_ID_TYPE:'+key)
    ts=obj.get('timestamp') if type(obj.get('timestamp')) is int and 0<=obj['timestamp']<2**63 else None
    if ts is None: problems.append('TIME_UNAVAILABLE')
    proc=process_ref(scope,obj.get('hostProcessId'),obj.get('processEntityId'))
    parent=process_ref(scope,obj.get('hostParentProcessId'),obj.get('parentEntityId'))
    thread=process_ref(scope,obj.get('hostThreadId'),obj.get('threadEntityId'))
    if proc is None: problems.append('PROCESS_INSTANCE_UNAVAILABLE')
    if parent is None: problems.append('PARENT_INSTANCE_UNAVAILABLE')
    problems.append('COLLECTOR_ENTITY_HASH_COLLISION_POSSIBLE')
    rv=obj.get('returnValue') if type(obj.get('returnValue')) is int and -2**63<=obj['returnValue']<2**63 else None
    if 'returnValue' in obj and rv is None: malformed=True;problems.append('RETURN_TYPE')
    operation={'execve':'exec','sched_process_exec':'exec','sched_process_fork':'create_task',
        'sched_process_exit':'terminate','security_file_open':'open','openat':'open',
        'security_socket_connect':'connect','socket_accept':'accept'}.get(name,name or 'unknown')
    stage='UNCLASSIFIED'; outcome='UNAVAILABLE'; layer=None;quantity=None
    syscall=name in ('openat','read','write','connect','execve')
    # Request timestamp for syscall events even though emitted at exit, except exec entry.
    time_meaning='syscall entry time, epoch ns (not completion time)' if syscall else 'hook observation time, epoch ns'
    if category=='SYSTEM_EVENT' and not malformed:
        if name in ('security_file_open','security_socket_connect'):
            stage='REQUEST_OBSERVED'
        elif name=='execve':
            if rv==0: stage='REQUEST_OBSERVED'
            elif rv in (-4,-512,-513,-514,-516):
                stage='OUTCOME_OBSERVED';outcome='INCOMPLETE';layer='exec syscall interrupted/restart'
            elif rv is not None and -4095<=rv<0:
                stage='OUTCOME_OBSERVED';outcome='FAILURE';layer='exec syscall'
            elif rv is not None: problems.append('UNSUPPORTED_RETURN_VALUE')
            else: problems.append('RETURN_VALUE_UNAVAILABLE')
        elif name=='sched_process_exec':
            stage='EXECUTION_OBSERVED';outcome='SUCCESS';layer='kernel image execution'
        elif name=='sched_process_fork':
            stage='CREATION_OBSERVED';outcome='SUCCESS';layer='task creation (may be thread)'
        elif name=='sched_process_exit':
            stage='TERMINATION_OBSERVED';outcome='OBSERVED';layer='process group' if args.get('process_group_exit') else 'thread'
        elif name=='socket_accept':
            stage='SOCKET_STATE_OBSERVED'  # hook synthesizes returnValue=0; no syscall outcome
            problems.append('ACCEPT_RESULT_NOT_REPORTED')
        elif name in ('openat','read','write','connect'):
            if rv is None: problems.append('RETURN_VALUE_UNAVAILABLE')
            elif rv in (-115,-114,-4,-512,-513,-514,-516):
                stage='OUTCOME_OBSERVED';outcome='INCOMPLETE';layer='syscall; asynchronous/interrupted/restart'
            elif -4095<=rv<0:
                stage='OUTCOME_OBSERVED';outcome='FAILURE';layer='syscall'
            elif rv>=0 and (name!='connect' or rv==0):
                stage='OUTCOME_OBSERVED';outcome='SUCCESS';layer='syscall'
                quantity=rv if name in ('read','write','openat') else None
                if name in ('read','write') and 'count' in args and rv>args['count']:
                    outcome='CONFLICTING';problems.append('RESULT_EXCEEDS_REQUEST')
            else: problems.append('UNSUPPORTED_RETURN_VALUE')
    if name in ('sched_process_exec','sched_process_fork','sched_process_exit','security_file_open','security_socket_connect','socket_accept') and rv is not None and rv!=0:
        outcome='CONFLICTING';problems.append('HOOK_RETURN_CONFLICTS_WITH_PINNED_EMISSION')
    if missing: outcome='UNAVAILABLE';problems.append('OPERATION_BINDING_INCOMPLETE')
    # No cross-event descriptor lifetime or pathname joins are constructed.
    file_ref=None; socket_ref=None; child_ref=None
    if operation in ('open','read','write','exec') and category=='SYSTEM_EVENT':
        file_ref=dict(reference_id=identity('file_occurrence',rid),kind='OCCURRENCE_ONLY',
            process_ref=proc,path=args.get('pathname'),fd=quantity if name=='openat' and outcome=='SUCCESS' else args.get('fd'),
            device=args.get('dev'),inode=args.get('inode'),ctime=args.get('ctime'),mount_namespace=obj.get('mountNamespace'),
            limitation='path is not object/content identity; descriptor lifetime unestablished; read/write may address a non-file FD')
    if operation in ('connect','accept') and category=='SYSTEM_EVENT':
        endpoints=[]
        for k,role in [('addr','remote'),('remote_addr','remote'),('local_addr','local')]:
            if k in args:
                try: endpoints.append(endpoint(args[k],role))
                except (ValueError,KeyError,TypeError): malformed=True;problems.append('INVALID_SOCKADDR')
        socket_ref=dict(reference_id=identity('socket_occurrence',rid),process_ref=proc,fd=args.get('sockfd'),
            endpoints=endpoints,transport_protocol=None,network_namespace=scope.network_namespace,
            namespace_basis='declared collection scope; event has no netns field',
            limitation='descriptor lifetime and transport protocol unavailable; accept sockfd is listening FD')
    if name=='sched_process_fork' and not missing:
        child_ref=dict(reference_id=identity('child_lifetime',scope.host,scope.boot,scope.collector,args['child_tid'],args['start_time']),
            host_pid=args['child_pid'],host_tid=args['child_tid'],namespace_pid=args.get('child_ns_pid'),
            namespace_tid=args.get('child_ns_tid'),start_time=args['start_time'],
            kind='PROCESS' if args['child_tid']==args['child_pid'] else 'THREAD',
            limitation='explicit task lifetime; not automatically equated to collector processEntityId')
    if malformed: outcome='UNAVAILABLE';stage='UNCLASSIFIED'
    image=identity('image_revision',proc,rid) if name=='sched_process_exec' and outcome=='SUCCESS' and proc else None
    opid=identity('operation',scope.model_dump(),thread,ts,name,args) if syscall and thread and ts is not None else identity('operation_occurrence',rid)
    facts={k:Fact(value=v,source_path='args.'+k,influenceability=Influence.ATTACKER_INFLUENCEABLE) for k,v in args.items()}
    for k in ('processName','executable','threadStartTime','hostProcessId','hostThreadId','processId','threadId','pidNamespace','mountNamespace','processEntityId','parentEntityId'):
        if k in obj: facts[k]=Fact(value=obj[k],source_path=k,influenceability=Influence.ATTACKER_INFLUENCEABLE if k in ('processName','executable') else Influence.UNKNOWN)
    if opaque: problems.append('UNMAPPED_FIELDS_RETAINED')
    incomplete=any(p in problems for p in ('RETURN_VALUE_UNAVAILABLE','UNSUPPORTED_RETURN_VALUE','HOOK_RETURN_CONFLICTS_WITH_PINNED_EMISSION'))
    disposition='MALFORMED' if malformed else 'UNSUPPORTED' if category!='SYSTEM_EVENT' else 'PARTIAL' if missing or proc is None or ts is None or opaque or incomplete else 'SUPPORTED'
    return Observation(source_record_id=rid,raw=loc,event_name=name,disposition=disposition,category=category,
        timestamp_ns=ts,timestamp_meaning=time_meaning,process_ref=proc,parent_ref=parent,thread_ref=thread,
        image_revision_ref=image,operation_id=opid,operation=operation,stage=stage,outcome=outcome,outcome_layer=layer,
        return_value=rv,result_quantity=quantity,file_reference=file_ref,socket_reference=socket_ref,child_reference=child_ref,
        facts=facts,original_fields=obj,unmapped_fields=opaque,uncertainty=tuple(sorted(set(problems))))


def read_records(path,scope,*,source_file=None,max_record_bytes=1048576):
    path=Path(path)
    with path.open('rb') as f: file_hash=hashlib.file_digest(f,'sha256').hexdigest()
    with path.open('rb') as f:
        offset=0;line=0
        while raw:=f.readline(max_record_bytes+1):
            if len(raw)>max_record_bytes: raise ValueError('record byte budget exceeded; input not silently truncated')
            line+=1
            yield normalize(raw,scope=scope,source_file=source_file or path.name,file_sha256=file_hash,offset=offset,line=line)
            offset+=len(raw)


def trace_raw(observation,root):
    loc=observation.raw;root=Path(root).resolve();path=(root/loc.source_file).resolve()
    if not path.is_relative_to(root): raise ValueError('locator escapes root')
    with path.open('rb') as f:
        if hashlib.file_digest(f,'sha256').hexdigest()!=loc.file_sha256: raise ValueError('source file changed')
        f.seek(loc.byte_offset);raw=f.read(loc.byte_length)
    if digest(raw)!=loc.sha256: raise ValueError('raw bytes changed')
    rebound=normalize(raw,scope=loc.scope,source_file=loc.source_file,file_sha256=loc.file_sha256,offset=loc.byte_offset,line=loc.line)
    if rebound!=observation: raise ValueError('derived observation differs from raw replay')
    return raw
