#!/usr/bin/env python3
"""Run only the new missing-check suite against a disposable pinned checkpoint.

No campaign, provider, live authority, package installation or source modification.
The original 463-method receipt is reused; this runner does not repeat that suite.
"""
from pathlib import Path
import argparse,hashlib,json,os,sys,time,unittest,subprocess,traceback
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))

def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def sha(b):return hashlib.sha256(b).hexdigest()
def inventory(root):
    result={}
    for p in sorted(root.rglob('*')):
        rel=p.relative_to(root)
        if any(x in ('scratch','__pycache__') for x in rel.parts):continue
        if p.is_symlink():raise ValueError('INPUT_SYMLINK')
        if p.is_file():
            b=p.read_bytes();result[rel.as_posix()]={'bytes':len(b),'sha256':sha(b)}
    return result

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--candidate',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True)
    a=p.parse_args();os.umask(0o077)
    if not sys.flags.isolated or not sys.dont_write_bytecode:raise ValueError('USE_PYTHON_I_B')
    a.out.mkdir(parents=True,exist_ok=False)
    before=inventory(a.candidate)
    expected='af4a587bfb56f50d0bde1fdfc6be26a8c9784d91f0e88a8573aa8067b346236c'
    if sha(canonical(before))!=expected:raise ValueError('FULL_CHECKPOINT_PIN_MISMATCH')
    from network_guard import install
    guard=install()
    # Verify inheritance using forbidden socket creation only; no connection or DNS.
    probe=subprocess.run([sys.executable,'-I','-B','-c',
        'import ctypes,errno; c=ctypes.CDLL(None,use_errno=True); r=c.socket(2,1,0); assert r==-1 and ctypes.get_errno()==errno.EPERM; print("INHERITED_DENIAL_CONFIRMED")'],
        env={},capture_output=True,text=True,timeout=5)
    if probe.returncode or probe.stdout.strip()!='INHERITED_DENIAL_CONFIRMED':raise ValueError('INHERITED_GUARD_FAILED')
    sys.path.insert(0,str(a.candidate));sys.path.insert(0,str(HERE.parent/'tests'))
    import launcher
    from launcher import authority,transport,binding
    def forbidden(*a,**k):raise RuntimeError('REAL_AUTHORITY_OR_TRANSPORT_FORBIDDEN_IN_FINALIZATION')
    authority.production_store=forbidden;transport.production_store=forbidden;transport._actual_worker_factory=forbidden
    from efs_bridge import https_transport
    https_transport._actual_worker_factory=forbidden
    source=binding.check_source();assert source['source_inventory_sha256']=='6ac466795672ffad146488270028edb08f2fd80506197c990ccf711949e692fc'
    import test_finalization as tests
    tests.configure(a.candidate,HERE.parent,a.out)
    from test_record import MethodResult
    suite=unittest.defaultTestLoader.loadTestsFromModule(tests)
    def flat(s):
        for x in s:
            if isinstance(x,unittest.TestSuite):yield from flat(x)
            else:yield x
    ids=[x.id() for x in flat(suite)]
    start=time.monotonic()
    with (a.out/'TEST_LOG.txt').open('x') as log:
        result=unittest.TextTestRunner(stream=log,verbosity=2,resultclass=MethodResult).run(suite)
    after=inventory(a.candidate)
    report=result.accounting()
    report.update(schema='efs-bounded-finalization-test-receipt/1',
       passed=bool(result.wasSuccessful() and not result.skipped and before==after),
       source_inventory_sha256=source['source_inventory_sha256'],
       full_checkpoint_sha256=expected, source_unchanged=before==after,
       finalization_source_files={p.relative_to(HERE.parent).as_posix():{'bytes':p.stat().st_size,'sha256':sha(p.read_bytes())}
           for folder in ('tools','tests','fixtures') for p in sorted((HERE.parent/folder).rglob('*')) if p.is_file()},
       guard=guard,guard_inherited_after_exec=True,discovered_method_ids=ids,
       discovered_ids_reconciled=sorted(ids)==sorted(x['id'] for x in report['outcomes']),
       elapsed_seconds=time.monotonic()-start,python=sys.version,uid=os.getuid(),
       provider_requests=0,codex_requests=0,production_transitions=0,
       product_full_suite_rerun=False, inherited_463_methods_not_counted_as_fresh=True,
       workflows=tests.RUNS,limitations=['Hosted execution, not owner workstation attestation.',
           'Synthetic/replayed data, not new model observations or security efficacy.',
           'Network seccomp and parent audit are not a filesystem sandbox.',
           'Source-bound author checks, not formal independent signoff.'])
    (a.out/'CHECK.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps({k:report[k] for k in ['passed','tests_run','failures','errors','skipped','source_unchanged','source_inventory_sha256','elapsed_seconds']}))
    return 0 if report['passed'] and report['discovered_ids_reconciled'] else 1
if __name__=='__main__':raise SystemExit(main())
