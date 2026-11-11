"""Trusted offline test driver, outside the payload. Never a runtime entry option."""
import importlib.util
import json
import os
from pathlib import Path
import sys


def main():
    payload, evidence, data, test_file, pytest_site = map(lambda p:Path(p).absolute(),sys.argv[1:])
    events=[]
    def audit(event,args):
        if event in {'subprocess.Popen','os.system','os.exec','os.posix_spawn','os.fork','os.kill','os.killpg','socket.__new__'} or (
                event=='ctypes.dlopen' and args and 'nftables' in str(args[0]).lower()):
            events.append(event)
            raise RuntimeError('offline test boundary prohibited: '+event)
    sys.addaudithook(audit)
    def no_namespace(*args,**kwargs):
        events.append('namespace syscall')
        raise RuntimeError('offline test forbids namespace entry/creation')
    for name in ('setns','unshare'):
        if hasattr(os,name):setattr(os,name,no_namespace)
    spec=importlib.util.spec_from_file_location('efs_staged_entry',payload/'lab_tcp_helper.py')
    entry=importlib.util.module_from_spec(spec);sys.modules[spec.name]=entry;spec.loader.exec_module(entry)
    helper=entry.load_helper()
    paths_at_bootstrap=list(sys.path)
    sys.path.append(str(pytest_site))  # Test harness only, after fixed runtime paths.
    import pytest
    phases=[]
    class Observer:
        def pytest_configure(self,config):config._efs_test_data=data
        def pytest_runtest_logreport(self,report):phases.append(dict(nodeid=report.nodeid,when=report.when,outcome=report.outcome))
    status=pytest.main(['-q','-rs','-p','no:cacheprovider','-o','pythonpath=','--confcutdir',str(test_file.parent),
        '--basetemp',str(evidence/'temporary'),'--junitxml',str(evidence/'tests.xml'),str(test_file)],plugins=[Observer()])
    modules={n:str(Path(m.__file__).resolve()) for n,m in tuple(sys.modules.items()) if getattr(m,'__file__',None)}
    app={n:p for n,p in modules.items() if n=='evidence_first_soc' or n.startswith('evidence_first_soc.')}
    roots={p.name.split('.')[0] for p in (payload/'dependencies').iterdir() if '.dist-info' not in p.name}
    deps={n:p for n,p in modules.items() if n.split('.')[0] in roots}
    identity=dict(isolated=sys.flags.isolated,no_site=sys.flags.no_site,dont_write_bytecode=sys.dont_write_bytecode,
        pytest_pythonpath_override='empty; no authoritative src injection',
        entry=str(payload/'lab_tcp_helper.py'),bootstrap_search_path=paths_at_bootstrap,application=app,dependencies=deps,
        application_identity=bool(app) and all(Path(p).is_relative_to(payload/'python') for p in app.values()),
        dependency_identity=bool(deps) and all(Path(p).is_relative_to(payload/'dependencies') for p in deps.values()),boundary_events=events)
    (evidence/'runtime-identity.json').write_text(json.dumps(identity,indent=2)+'\n')
    (evidence/'test-phases.json').write_text(json.dumps(phases,indent=2)+'\n')
    if not identity['application_identity'] or not identity['dependency_identity'] or events:return 1
    return status


if __name__=='__main__':raise SystemExit(main())
