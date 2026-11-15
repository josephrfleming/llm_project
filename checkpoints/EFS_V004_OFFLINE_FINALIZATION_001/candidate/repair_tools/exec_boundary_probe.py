#!/usr/bin/env python3
"""Synthetic nonroot exec-boundary observations. No credential or network I/O."""
import ctypes
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time

ROOT=Path(sys.argv[1]).resolve()
STAGE=sys.argv[2];MODE=sys.argv[3]
sys.path.insert(0,str(ROOT))
libc=ctypes.CDLL(None,use_errno=True)
libc.prctl.argtypes=[ctypes.c_int]+[ctypes.c_ulong]*4;libc.prctl.restype=ctypes.c_int

def observation():
    return {'uid':os.getuid(),'dumpable':libc.prctl(3,0,0,0,0),
            'core_limits':list(resource.getrlimit(resource.RLIMIT_CORE))}

if STAGE=='parent':
    if os.getuid()==0:
        os.setgroups([]);os.setgid(65534);os.setuid(65534)
    from launcher.credentials import protect_process
    protect_process()
    before=observation()
    if MODE=='actual-script':
        # Exact production worker filename, no instrumentation and empty stdin.
        import launcher
        from efs_bridge import https_worker
        command=[sys.executable,'-I','-B',str(Path(https_worker.__file__).resolve()),
                 '--deadline-ns',str(time.monotonic_ns()+3_000_000_000),
                 '--parent-pid',str(os.getpid())]
        child=subprocess.run(command,input=b'',capture_output=True,timeout=5,env={})
        import struct
        raw=child.stdout;frames=[]
        while raw:
            n=struct.unpack('!I',raw[:4])[0]
            frames.append(json.loads(raw[4:4+n]));raw=raw[4+n:]
        print(json.dumps({'parent':before,'worker':{'frames':frames,'returncode':child.returncode,
                        'stderr_bytes':len(child.stderr)},'credential_bytes_supplied':0}))
    else:
        child=subprocess.run([sys.executable,'-I','-B','-S',str(Path(__file__).resolve()),
                              str(ROOT),'child',MODE],input='',capture_output=True,text=True,timeout=6,env={})
        if child.returncode!=0:raise RuntimeError('SYNTHETIC_EXEC_CHILD_FAILED:'+child.stderr[:500])
        print(json.dumps({'parent':before,'child':json.loads(child.stdout),'credential_bytes_supplied':0}))
elif STAGE=='child':
    before=observation()
    if MODE=='generic':
        print(json.dumps({'before':before,'diagnostic':'GENERIC_EXEC_RESET_IS_EXPECTED'}));sys.exit(0)
    import launcher
    from efs_bridge import https_worker as w
    from unittest.mock import patch,Mock
    from contextlib import ExitStack
    obs={};events=[];exchange_calls=[]
    def read_boundary():
        obs.update(observation());raise ValueError('SYNTHETIC_STOP_BEFORE_CONFIG_READ')
    def no_exchange(*args,**kwargs):
        exchange_calls.append(True);raise AssertionError('NETWORK_EXCHANGE_FORBIDDEN')
    sys.argv=['actual-worker-main','--deadline-ns',str(time.monotonic_ns()+3_000_000_000),
              '--parent-pid',str(os.getppid())]
    with ExitStack() as stack:
        stack.enter_context(patch.object(w,'read_config',side_effect=read_boundary))
        stack.enter_context(patch.object(w,'perform_exchange',side_effect=no_exchange))
        stack.enter_context(patch.object(w,'emit',side_effect=events.append))
        if MODE=='core-failure':stack.enter_context(patch.object(w.resource,'setrlimit',side_effect=OSError('SYNTHETIC')))
        elif MODE=='core-mismatch':stack.enter_context(patch.object(w.resource,'getrlimit',return_value=(0,1)))
        elif MODE in ('set-failure','get-mismatch'):
            # Parent guard must still execute its actual prctl. Only protection
            # calls are fault-injected and all observations remain synthetic.
            fake=Mock()
            def call(option,*values):
                if option==4 and MODE=='set-failure':return -1
                if option==3 and MODE=='get-mismatch':return 1
                return libc.prctl(option,*values)
            fake.prctl.side_effect=call
            stack.enter_context(patch.object(w.ctypes,'CDLL',return_value=fake))
        elif MODE=='deadline-after-protection':
            original=w.protect_credential_process
            def delayed():
                original();w.time.monotonic_ns=lambda:int(sys.argv[2])+1
            stack.enter_context(patch.object(w,'protect_credential_process',side_effect=delayed))
        elif MODE!='boundary':raise ValueError('BAD_SYNTHETIC_MODE')
        rc=w.main()
    print(json.dumps({'before':before,'at_first_config_read':obs,'returncode':rc,'events':events,
                      'exchange_calls':len(exchange_calls),'credential_read':False}))
else:raise ValueError('BAD_STAGE')
