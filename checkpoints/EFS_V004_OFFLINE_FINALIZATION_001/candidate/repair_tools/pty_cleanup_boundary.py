"""V003 expanded PTY boundary injections, derived from the preserved reviewer helper. No source edits or secret input.
Signals are real os.kill calls. Trace injection selects a source-line scheduling
boundary, not a naturally measured timing frequency. All terminals/state are new.
"""
import sys,os,signal,pty,select,termios,time,json,hashlib,inspect
from pathlib import Path
ROOT=Path(sys.argv[1]);MODE=sys.argv[2];sys.path.insert(0,str(ROOT))
from launcher import credentials as c
from launcher_tests.helpers import bundle,store_for
from launcher.authority import Controller
from launcher.storage import digest
b=bundle();store=store_for(b);ctrl=Controller(store);ctrl.consume(digest(b['contract']),digest(b['grant']))
marker=store.path/'CONSUMED.json';before=marker.read_bytes()
rf,wf=os.pipe();pid,master=pty.fork()
if pid==0:
 os.close(rf);handled=(signal.SIGINT,signal.SIGTERM,signal.SIGHUP);old_delivered=[]
 def original_handler(sig,frame):old_delivered.append(sig)
 for s in handled:signal.signal(s, signal.SIG_DFL if MODE.startswith('default_') else original_handler)
 signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGUSR1} | ({signal.SIGTERM} if MODE=='originally_blocked_TERM' else set()))
 oldmask=signal.pthread_sigmask(signal.SIG_BLOCK,set());oldhandlers={s:signal.getsignal(s) for s in handled}
 opened=[];realopen=c.os.open;realclose=c.os.close;realset=c.termios.tcsetattr;realwrite=c.os.write;realread=c.os.read;realmask=signal.pthread_sigmask
 obs={'mode':MODE,'trace_injected':False,'second_signal':None,'ordinary_signal_numbers':[]};calls=0
 def opening(path,*a,**kw):
  fd=realopen(path,*a,**kw)
  if path=='/dev/tty':opened.append(fd)
  return fd
 c.os.open=opening
 def reading(fd,n):
  if MODE.startswith('read_error_entry_'):raise OSError('SYNTHETIC_READ_ERROR')
  if MODE.startswith('read_flush_'):
   # Real readiness was observed, then discard synthetic queued newline before
   # the actual nonblocking read. A real signal must not leave that read stuck.
   termios.tcflush(fd,termios.TCIFLUSH)
   os.kill(os.getpid(),signal.SIGHUP if MODE.endswith('HUP') else signal.SIGTERM)
  value=realread(fd,n)
  if MODE.startswith('after_read_'):os.kill(os.getpid(),signal.SIGHUP if MODE.endswith('HUP') else signal.SIGTERM)
  return value
 c.os.read=reading
 cleanup_mask_failed=False
 def masking(how,values):
  global cleanup_mask_failed
  if MODE=='cleanup_mask_failure' and opened and calls and how==signal.SIG_BLOCK and values and not cleanup_mask_failed:
   cleanup_mask_failed=True
   raise OSError('SYNTHETIC_CLEANUP_MASK_FAILURE')
  return realmask(how,values)
 if MODE=='cleanup_mask_failure':c.signal.pthread_sigmask=masking

 def attributes(fd,how,attrs):
  global calls
  calls+=1
  if MODE=='restore_failure' and calls==2:raise OSError('SYNTHETIC_ATTRIBUTE_RESTORE_FAILURE')
  return realset(fd,how,attrs)
 c.termios.tcsetattr=attributes
 def writing(fd,data):
  if MODE=='newline_failure' and opened and fd==opened[0] and data==b'\n':raise OSError('SYNTHETIC_NEWLINE_FAILURE')
  return realwrite(fd,data)
 c.os.write=writing
 lines,start=inspect.getsourcelines(c.tty_line)
 positions={}
 for i,line in enumerate(lines,start):
  if 'signal.pthread_sigmask(signal.SIG_BLOCK, handled)' in line:positions['block']=i
  if 'if old is not None:' in line:positions['masked']=i
  if 'signal.pthread_sigmask(signal.SIG_SETMASK, original_mask)' in line and 'unmask' not in positions:positions['unmask']=i
  if 'value=os.read(fd,1)' in line:positions['read']=i
 target=None;signum=signal.SIGHUP if MODE.endswith('HUP') else signal.SIGTERM
 if MODE.startswith(('entry_repeat_','timeout_entry_','normal_entry_','read_error_entry_')):target=positions['block']
 elif MODE.startswith(('masked_repeat_','default_masked_repeat_')):target=positions['masked']
 elif MODE.startswith('setup_'):target=positions['unmask']
 elif MODE.startswith('read_'):target=positions['read']
 def trace(frame,event,arg):
  if event=='line' and not obs['trace_injected'] and ((frame.f_code is c.tty_line.__code__ and frame.f_lineno==target) or (MODE.startswith('handler_entry_repeat_') and frame.f_code.co_name=='note_signal' and frame.f_code.co_filename==c.__file__)):
   obs['trace_injected']=True;obs['injection_line']=frame.f_lineno;obs['mask_at_injection']=sorted(int(x) for x in signal.pthread_sigmask(signal.SIG_BLOCK,set()))
   obs['ordinary_signal_numbers'].append(int(signum));obs['second_signal']=int(signum) if 'repeat' in MODE else None
   sys.settrace(None);os.kill(os.getpid(),signum)
  return trace
 if target or MODE.startswith('handler_entry_repeat_'):sys.settrace(trace)
 exc=None;began=time.monotonic()
 try:c.tty_line('REVIEW_SYNTHETIC_EMPTY_PROMPT> ',secret=not MODE.startswith(('normal_entry_','after_read_')),deadline_ns=(None if MODE=='no_deadline_TERM' else time.monotonic_ns()+(300_000_000 if MODE=='timeout' or MODE.startswith('timeout_entry_') or MODE=='originally_blocked_TERM' else 3_000_000_000)))
 except BaseException as e:exc={'type':type(e).__name__,'signum':getattr(e,'signum',None)}
 finally:sys.settrace(None)
 descriptors=[]
 for fd in opened:
  try:os.fstat(fd);descriptors.append({'fd':fd,'closed':False})
  except OSError:descriptors.append({'fd':fd,'closed':True})
 obs.update(exception=exc,echo_in_child_after=bool(termios.tcgetattr(0)[3]&termios.ECHO),handlers_restored=all(signal.getsignal(s)==v for s,v in oldhandlers.items()),mask_restored=signal.pthread_sigmask(signal.SIG_BLOCK,set())==oldmask,original_handlers_delivered=old_delivered,descriptors=descriptors,attribute_set_calls=calls,original_mask=sorted(int(x) for x in oldmask),pending_signals=sorted(int(x) for x in signal.sigpending()),elapsed_seconds=time.monotonic()-began)
 realwrite(wf,json.dumps(obs,sort_keys=True).encode());realclose(wf)
 # _exit closes only this disposable process. Observe failures before that exit.
 os._exit(0)
os.close(wf);received=b'';end=time.monotonic()+5;status=None;sent=False;echo_during=None
try:
 while time.monotonic()<end:
  ready,_,_=select.select([master],[],[],0.01)
  if ready:
   try:received+=os.read(master,4096)
   except OSError:pass
  if not sent and b'> ' in received:
   sent=True;echo_during=bool(termios.tcgetattr(master)[3]&termios.ECHO)
   if MODE.startswith(('read_','normal_entry_','after_read_')):os.write(master,b'\n') # empty line; no key
   elif MODE=='timeout' or MODE.startswith(('setup_','timeout_entry_')):pass
   else:os.kill(pid,signal.SIGHUP if MODE=='single_HUP' else signal.SIGINT if MODE=='single_INT' else signal.SIGTERM)
  got,st=os.waitpid(pid,os.WNOHANG)
  if got:status=st;break
 if status is None:os.kill(pid,signal.SIGKILL);_,status=os.waitpid(pid,0);raise RuntimeError('REVIEW_PTY_TIMEOUT')
 echo_after=bool(termios.tcgetattr(master)[3]&termios.ECHO)
 raw=os.read(rf,65536);child=json.loads(raw) if raw else None
finally:os.close(master);os.close(rf)
try:ctrl.consume(digest(b['contract']),digest(b['grant']));blocked=False
except (ValueError,OSError):blocked=True
print(json.dumps({'mode':MODE,'child':child,'prompt_observed':sent,'echo_during':echo_during,'echo_after':echo_after,'wait_status':status,'secret_bytes_submitted':0,'synthetic_marker_path':str(marker),'synthetic_consumption_sha256_before':hashlib.sha256(before).hexdigest(),'synthetic_consumption_sha256_after':hashlib.sha256(marker.read_bytes()).hexdigest(),'synthetic_consumption_unchanged':marker.read_bytes()==before,'reconsume_blocked':blocked,'production_authority_accessed':False},sort_keys=True))
