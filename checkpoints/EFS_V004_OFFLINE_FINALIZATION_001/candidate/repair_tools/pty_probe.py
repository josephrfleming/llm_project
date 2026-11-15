#!/usr/bin/env python3
"""Disposable PTY, no submitted key. Observe actual prompt and synthetic grant."""
import json
import os
from pathlib import Path
import pty
import select
import signal
import sys
import termios
import time

ROOT=Path(sys.argv[1]).resolve();kind=sys.argv[2]
sys.path.insert(0,str(ROOT))
from launcher.credentials import tty_line
from launcher_tests.helpers import bundle,store_for
from launcher.authority import Controller
from launcher.storage import digest
# This is clearly synthetic scratch state, not production_store().
b=bundle();store=store_for(b);controller=Controller(store)
used=controller.consume(digest(b['contract']),digest(b['grant']))
marker=store.path/'CONSUMED.json';before=marker.read_bytes()
read_fd,write_fd=os.pipe()
pid,master=pty.fork()
if pid==0:
    os.close(read_fd)
    handlers={sig:signal.getsignal(sig) for sig in (signal.SIGINT,signal.SIGTERM,signal.SIGHUP)}
    mask=signal.pthread_sigmask(signal.SIG_BLOCK,set())
    failure=None
    if kind.startswith('EARLY_') or kind.startswith('LATE_'):
        import launcher.credentials as c
        real_write=c.os.write;real_read=c.os.read
        target=getattr(signal,kind.split('_',1)[1]);sent=False
        def early(fd,data):
            global sent
            if not sent and b'SYNTHETIC_EMPTY_PROMPT' in data:
                sent=True;os.kill(os.getpid(),target)
            return real_write(fd,data)
        def late(fd,n):
            os.kill(os.getpid(),target)
            return real_read(fd,n)
        if kind.startswith('EARLY_'):c.os.write=early
        else:c.os.read=late
    try:
        tty_line('SYNTHETIC_EMPTY_PROMPT> ',secret=True,
                 deadline_ns=time.monotonic_ns()+(300_000_000 if kind=='TIMEOUT' else 4_000_000_000))
    except BaseException as exc:failure=type(exc).__name__
    restored=all(signal.getsignal(sig)==value for sig,value in handlers.items())
    mask_restored=signal.pthread_sigmask(signal.SIG_BLOCK,set())==mask
    os.write(write_fd,json.dumps({'exception':failure,'handlers_restored':restored,'mask_restored':mask_restored}).encode())
    os.close(write_fd);os._exit(0)
os.close(write_fd)
received=b'';deadline=time.monotonic()+6;status=None;saw=False;echo_during=None
try:
    while time.monotonic()<deadline:
        ready,_,_=select.select([master],[],[],0.02)
        if ready:
            try:received+=os.read(master,4096)
            except OSError:pass
        if not saw and b'> ' in received:
            saw=True;echo_during=bool(termios.tcgetattr(master)[3]&termios.ECHO)
            if kind.startswith('LATE_'):
                os.write(master,b'\n') # Empty line only; zero secret bytes.
            elif kind!='TIMEOUT' and not kind.startswith('EARLY_'):os.kill(pid,getattr(signal,kind))
        got,exitstatus=os.waitpid(pid,os.WNOHANG)
        if got:status=exitstatus;break
    if status is None:
        os.kill(pid,signal.SIGKILL);_,status=os.waitpid(pid,0)
        raise RuntimeError('SYNTHETIC_PTY_TIMEOUT')
    echo_after=bool(termios.tcgetattr(master)[3]&termios.ECHO)
    raw=os.read(read_fd,65536);child=json.loads(raw) if raw else None
finally:
    os.close(master);os.close(read_fd)
try:
    controller.consume(digest(b['contract']),digest(b['grant']))
    blocked=False
except (ValueError,OSError):blocked=True
print(json.dumps({'case':kind,'synthetic_pty_only':True,'secret_bytes_submitted':0,
                  'prompt_observed':saw,'echo_while_prompting':echo_during,'echo_after':echo_after,
                  'wait_status':status,'child':child,'synthetic_consumption_unchanged':marker.read_bytes()==before,
                  'second_consumption_blocked':blocked,'production_authority_touched':False}))
