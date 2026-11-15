"""Fail-closed Linux network denial for offline verification, inherited over exec.

No library installation or network namespace creation. Requires an already
installed libseccomp.so.2. This is test containment, not production networking.
"""
import ctypes
import errno
import os
import resource
import sys

BLOCKED = ('socket','socketpair','connect','bind','listen','accept','accept4',
           'sendto','sendmsg','sendmmsg','recvfrom','recvmsg','recvmmsg',
           'io_uring_setup','io_uring_enter','io_uring_register')


def install():
    if not sys.platform.startswith('linux'):
        raise RuntimeError('OFFLINE_KERNEL_NETWORK_GUARD_REQUIRES_LINUX')
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc=ctypes.CDLL(None,use_errno=True)
    libc.prctl.argtypes=[ctypes.c_int]+[ctypes.c_ulong]*4
    libc.prctl.restype=ctypes.c_int
    if libc.prctl(38,1,0,0,0)!=0:
        raise RuntimeError('OFFLINE_NO_NEW_PRIVS_FAILED')
    try:
        sec=ctypes.CDLL('libseccomp.so.2',use_errno=True)
    except OSError:
        raise RuntimeError('OFFLINE_SECCOMP_UNAVAILABLE_NO_TESTS_STARTED') from None
    sec.seccomp_init.argtypes=[ctypes.c_uint32];sec.seccomp_init.restype=ctypes.c_void_p
    sec.seccomp_rule_add.argtypes=[ctypes.c_void_p,ctypes.c_uint32,ctypes.c_int,ctypes.c_uint]
    sec.seccomp_rule_add.restype=ctypes.c_int
    sec.seccomp_load.argtypes=[ctypes.c_void_p];sec.seccomp_load.restype=ctypes.c_int
    sec.seccomp_release.argtypes=[ctypes.c_void_p];sec.seccomp_release.restype=None
    sec.seccomp_syscall_resolve_name.argtypes=[ctypes.c_char_p];sec.seccomp_syscall_resolve_name.restype=ctypes.c_int
    ctx=sec.seccomp_init(0x7fff0000)
    if not ctx:raise RuntimeError('OFFLINE_SECCOMP_INIT')
    installed=[]
    try:
        for name in BLOCKED:
            number=sec.seccomp_syscall_resolve_name(name.encode('ascii'))
            if number>=0:
                if sec.seccomp_rule_add(ctx,0x00050000|errno.EPERM,number,0)!=0:
                    raise RuntimeError('OFFLINE_SECCOMP_RULE')
                installed.append(name)
        if not {'socket','connect','sendto','sendmsg'}.issubset(installed):
            raise RuntimeError('OFFLINE_SECCOMP_REQUIRED_SYSCALL')
        if sec.seccomp_load(ctx)!=0:raise RuntimeError('OFFLINE_SECCOMP_LOAD')
    finally:sec.seccomp_release(ctx)
    # Only forbidden creation attempts: no address resolution or connection.
    denials=[]
    for family in (2,10,1):
        ctypes.set_errno(0);fd=libc.socket(family,1,0);err=ctypes.get_errno()
        if fd>=0:os.close(fd)
        if fd!=-1 or err!=errno.EPERM:raise RuntimeError('OFFLINE_NETWORK_GUARD_NOT_ENFORCED')
        denials.append({'family':family,'errno':err})
    def audit(event,args):
        if event in ('socket.__new__','socket.connect','socket.getaddrinfo','socket.sendto',
                     'socket.gethostbyname','socket.gethostbyaddr'):
            raise PermissionError('OFFLINE_NETWORK_FORBIDDEN')
        if event=='open' and args and isinstance(args[0],(str,bytes)):
            p=os.fsdecode(args[0])
            if '/.local/state/evidence-first-soc/' in p or p.endswith('/auth.json') or '/.ssh/' in p:
                raise PermissionError('OFFLINE_PRIVATE_STATE_FORBIDDEN')
    sys.addaudithook(audit)
    return {'type':'INHERITED_LINUX_SECCOMP_PLUS_PARENT_AUDIT',
            'blocked_syscalls':installed,'socket_creation_denials':denials,
            'no_new_privileges':True,'experimental_network_requests':0,
            'limitation':'Not a filesystem sandbox; reviewed tests use temporary synthetic state only.'}
