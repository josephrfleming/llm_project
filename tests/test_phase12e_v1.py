"""Prospective offline/synthetic tests only. No real capture, services or action execution."""
import importlib.util
import json
import os
from pathlib import Path
from unittest.mock import Mock
import pytest

from scripts.phase12e import protocol as p
from scripts.phase12e import manual_campaign as collect
from scripts.phase12e import human_custody as custody
from scripts.phase12e import analyze as analysis
from evidence_first_soc.campaign_execution.audit import attribute
from evidence_first_soc.campaign_preflight.protocol import classify
from evidence_first_soc.zeek_native.layer import Scope, read_records
from evidence_first_soc.zeek_detection.rules import frozen_hash


def test_original_failure_and_every_historical_file_preserved():
    b=p.read(p.OUT/'historical_baseline.json')
    assert all(p.filehash(p.ROOT/f)==h for f,h in b['files'].items())
    old=p.read(p.ROOT/'experiments/phase12d_r2/post_close_source_visibility_result_v1/result.json')
    assert old['SOURCE_VISIBILITY_SMOKE_GATE']=='FAIL' and old['ALL_FIVE_SOURCE_GATES_PASS']=='NO'
    assert old['valid_actions']==8 and old['invalid_actions']==2 and old['replacements']==0
    assert old['PRIMARY_CAMPAIGN_TRIALS_EXECUTED']==0
    assert frozen_hash()==p.RULE_HASH


def test_exact_subset_identity_ports_and_order():
    old=p.read(p.OLD/'trial_manifest.json')['primary_trials']
    selected=[r for r in old if r['rule_id'][-3:] in p.FAMILIES]
    new=p.originals()
    assert len(new)==40 and len(old)==50
    for family in p.FAMILIES:
        for label in ('POSITIVE','NEGATIVE'):
            assert sum(r['rule_id'][-3:]==family and r['planned_label']==label for r in new)==5
    expected=[tid for tid in p.read(p.OLD/'randomized_trial_order.json')['order'] if tid in {r['TRIAL_ID'] for r in selected}]
    assert [r['old_trial_id'] for r in new]==expected
    assert len({r['TRIAL_ID'] for r in new+[p.replacement(r) for r in new]})==80
    assert len({r['client_source_port'] for r in new+[p.replacement(r) for r in new]})==80
    for r in new:
        original=next(x for x in old if x['TRIAL_ID']==r['old_trial_id'])
        for field in ('action','destination','family','planned_label','expected_result','client_source_port','replacement_source_port'):
            assert r[field]==original[field]
        assert r['campaign_id']==p.CAMPAIGN and r['capture_session_id']==p.SESSION
        assert r['TRIAL_ID']!=original['TRIAL_ID']
        assert r['rule_id'][-3:] not in ('605','606')


def test_commands_reuse_only_reserved_port_substitution():
    from evidence_first_soc.smoke_gate.protocol import plan,client_argv
    for r in p.originals()+[p.replacement(r) for r in p.originals()]:
        old=next(x for x in plan(p.ROOT) if x['CONDITION_ID']==r['CONDITION_ID'])
        expected=client_argv(p.ROOT,Path('/tmp/synthetic-session'),old)
        flag='--source-port' if r['rule_id'][-3:] in ('601','602') else '--local-port'
        expected[expected.index(flag)+1]=str(r['client_source_port'])
        assert p.client_argv(Path('/tmp/synthetic-session'),r)==expected
    with pytest.raises(ValueError):p.client_argv(Path('/tmp/synthetic'),dict(p.originals()[0],client_source_port=1))


def test_replacement_order_ceiling_and_no_outcome_driven_input():
    good=dict(exit_code=0,action_completed=True,journal_valid=True)
    bad=dict(good,exit_code=28)
    assert p.replacement_reason(good) is None
    assert p.replacement_reason(bad)=='CLIENT_ACTION_FAILED'
    with pytest.raises(ValueError):p.replacement_reason(dict(good,predicate='NO_MATCH'))
    entries=[]
    for r in p.originals():
        entries += [dict(TRIAL_ID=r['TRIAL_ID'],receipt=bad),dict(TRIAL_ID=r['replacement_id'],receipt=bad,replacement_reason='CLIENT_ACTION_FAILED')]
        with pytest.raises(ValueError):p.replacement(p.replacement(r))
    p.validate_schedule(entries,complete=True)
    with pytest.raises(ValueError):p.validate_schedule(entries+[entries[-1]],complete=True)
    with pytest.raises(ValueError):p.validate_schedule(entries[1:],complete=True)
    with pytest.raises(ValueError):p.validate_schedule(entries[:1],complete=True)
    p.validate_schedule(entries[:1],complete=False)


def test_capture_bound_and_privilege_argv():
    b=p.read(p.OUT/'resource_budget.json')
    calculated=b['pre_capture_and_readiness_allowance_seconds']+b['max_action_slots']*b['per_slot_bound_seconds']+b['shutdown_capture_seconds']+b['shutdown_services_seconds']+b['flush_and_finalization_allowance_seconds']
    assert calculated==2924==b['worst_case_schedule_seconds']
    assert calculated<=b['capture_graceful_limit_seconds']==3600
    assert b['session_byte_limit']==1024**3 and b['offline_rss_mib']==2048 and b['offline_wall_seconds']==1200
    argv=p.capture_argv()
    assert argv[:8]==['/usr/bin/timeout','--foreground','--signal=INT','--kill-after=30s','3600s','/usr/bin/sudo','-n','--']
    assert '-S' not in argv and '-A' not in argv


def test_authorization_fails_before_any_runtime_operation(monkeypatch):
    monkeypatch.setattr(p,'verify',lambda *a,**k:'synthetic')
    reserve=Mock();bind=Mock();launch=Mock()
    monkeypatch.setattr(p,'reservation',reserve)
    monkeypatch.setattr(collect.socket,'socket',bind)
    monkeypatch.setattr(collect.subprocess,'Popen',launch)
    def denied():raise SystemExit('not available')
    monkeypatch.setattr(collect,'authorize',denied)
    with pytest.raises(SystemExit):collect.pretraffic('synthetic')
    for call in (reserve,bind,launch):call.assert_not_called()


def test_existing_session_replay_or_runtime_refused(tmp_path,monkeypatch):
    monkeypatch.setattr(p,'ROOT',tmp_path)
    for key in ('session_relative_path','replay_relative_path','runtime_relative_path'):
        path=tmp_path/p.read(p.OUT/'campaign_manifest.json')[key]
        path.mkdir(parents=True)
        with pytest.raises(ValueError,match='already exists'):p.reservation()
        path.rmdir()
    original=tmp_path/'existing';original.mkdir()
    link=tmp_path/p.read(p.OUT/'campaign_manifest.json')['session_relative_path'];link.symlink_to(original)
    with pytest.raises(ValueError,match='Symlink'):p.reservation()


def test_custody_copy_preserves_bytes_and_excludes_key(tmp_path,monkeypatch):
    helper=p.ROOT/'scripts/phase12d_r2/human_custody.py'
    monkeypatch.setattr(p,'ROOT',tmp_path)
    target=tmp_path/'scripts/phase12d_r2/human_custody.py';target.parent.mkdir(parents=True);target.write_bytes(helper.read_bytes())
    session=tmp_path/'synthetic';(session/'zeek').mkdir(parents=True);(session/'server').mkdir()
    source=session/'zeek/conn.log';source.write_bytes(b'{"synthetic":false}\r\n');source.chmod(0o600)
    key=session/'server/key.pem';key.write_bytes(b'synthetic excluded key')
    before=custody.inventory(source)
    assert all(not e['path'].endswith('key.pem') for e in custody.closed_inventory(session))
    copied=custody.copy_exact(source,tmp_path/'copy.log',os.getuid(),os.getgid())
    assert custody.inventory(source)==before and copied['SHA256']==before['SHA256']
    assert (tmp_path/'copy.log').read_bytes()==source.read_bytes()
    with pytest.raises(FileExistsError):custody.copy_exact(source,tmp_path/'copy.log',os.getuid(),os.getgid())


def test_attribution_cannot_choose_favorable_predicate(tmp_path):
    path=tmp_path/'conn.log'
    records=[dict(ts=100,uid='synthetic-'+str(i),**{'id.orig_h':'127.0.0.1','id.resp_h':'127.0.0.1','id.orig_p':41001,'id.resp_p':port,'proto':'tcp'}) for i,port in enumerate([65001,65002])]
    path.write_text(''.join(json.dumps(r)+'\n' for r in records))
    obs=list(read_records(path,Scope(sensor='synthetic',capture='synthetic')))
    trial=dict(start_epoch=100,end_epoch=101,capture_session_id='synthetic',family='conn',owned_source='127.0.0.1',owned_destination='127.0.0.1',client_source_port=41001)
    assert len(attribute(trial,obs))==2
    result=classify(dict(action_label='POSITIVE_CONDITION_PERFORMED'),dict(source_present=True,custody_valid=True,unambiguous=True,required_source_fields_present=True,predicate_results=['MATCH','NO_MATCH']))
    assert result['evaluable'] and not result['concordant']


def test_frozen_inputs_and_no_runtime_reservation_created():
    assert p.verify()==p.read(p.OUT/'integrity_manifest.json')['campaign_protocol_sha256']
    p.reservation()
    assert p.read(p.OUT/'campaign_manifest.json')['status']=='NOT_EXECUTED'
    assert p.read(p.OUT/'campaign_manifest.json')['execution_authorized_by_preparation'] is False


def test_collector_frozen_schedule_and_one_mechanical_replacement_without_processes(tmp_path,monkeypatch):
    """Run orchestration against simulated processes, clock and sockets only."""
    import builtins
    from types import SimpleNamespace
    session=tmp_path/'synthetic-session';runtime=tmp_path/'synthetic-runtime'
    monkeypatch.setattr(collect,'pretraffic',lambda _:('synthetic-hash',dict(session_relative_path=session,runtime_relative_path=runtime)))
    monkeypatch.setattr(p,'verify',lambda *a,**k:'synthetic-hash')
    monkeypatch.setattr(collect,'authorize',lambda:None)
    monkeypatch.setattr(collect.sys,'argv',['manual_campaign','--collect','synthetic-hash'])
    monkeypatch.setattr(collect.sys,'stdin',SimpleNamespace(isatty=lambda:True))
    monkeypatch.setattr(collect.os,'geteuid',lambda:1000)
    monkeypatch.setattr(builtins,'input',lambda _:p.AUTH_PHRASE)
    clock=SimpleNamespace(t=0)
    def sleep(s):clock.t+=s
    monkeypatch.setattr(collect,'time',SimpleNamespace(monotonic=lambda:clock.t,monotonic_ns=lambda:int(clock.t*1e9),time=lambda:1000+clock.t,sleep=sleep))
    monkeypatch.setattr(collect.socket,'socket',lambda *a:__import__('contextlib').nullcontext(SimpleNamespace(bind=lambda a:None)))
    monkeypatch.setattr(collect.subprocess,'check_output',lambda *a,**k:'/usr/bin/zeek version 8.0.6')
    monkeypatch.setattr(collect.subprocess,'run',lambda *a,**k:None)
    original=p.originals();byport={r['client_source_port']:r for r in original+[p.replacement(r) for r in original]}
    observed=[];fail_id=original[0]['TRIAL_ID'];launches=[]
    class Child:
        def __init__(self,argv,**kw):
            self.args=argv;self.pid=100+len(launches);self.code=None;launches.append(self)
            if argv[0]=='/usr/bin/timeout':
                kw['stdout'].write(b'listening on lo\n')
                assert kw['start_new_session'] is False and kw['stdin']==collect.subprocess.DEVNULL
            if '--source-port' in argv or '--local-port' in argv:
                flag='--source-port' if '--source-port' in argv else '--local-port'
                row=byport[int(argv[argv.index(flag)+1])];observed.append(row['TRIAL_ID'])
                self.code=28 if row['TRIAL_ID']==fail_id else 0
                if self.code==0:
                    file=session/('server/'+str(row['destination']['port'])+'.txt') if row['rule_id'][-3:] in ('601','602') else session/'server/access.log'
                    with file.open('ab') as f:
                        f.write(f"completed {row['client_source_port']}\n".encode() if row['rule_id'][-3:] in ('601','602') else b'127.0.0.1 synthetic 204 synthetic\n')
        def poll(self):return self.code
        def wait(self,timeout=None):return self.code
        def kill(self):self.code=-9
        def terminate(self):self.code=0
        def send_signal(self,sig):self.code=0
    monkeypatch.setattr(collect.subprocess,'Popen',Child)
    collect.main()
    assert observed==[original[0]['TRIAL_ID'],original[0]['replacement_id']]+[r['TRIAL_ID'] for r in original[1:]]
    state=p.read(session/'collection_state.json')
    assert state['PRIMARY_CAMPAIGN_TRIALS_EXECUTED']==40 and state['replacements']==1
    assert state['status']=='PRIMARY_SCHEDULE_COMPLETE' and state['capture_exit_status']==0
    assert len(p.read(session/'resolved_commands.json')['actions'])==80
    rows=[json.loads(line)['payload'] for line in (session/'journal/actions.jsonl').read_bytes().splitlines()]
    assert rows[0]['ACTION_STATUS']=='ACTION_FAILED' and rows[1]['replacement_reason']=='CLIENT_ACTION_FAILED'
    assert p.read(session/'journal/seal.json')['entries']==41


def test_offline_pipeline_preserves_missing_source_and_unexpected_predicate(tmp_path,monkeypatch):
    """Synthetic closed receipts/logs exercise all four unchanged executor partitions."""
    from evidence_first_soc.bounded_history.executor import Budget
    session=tmp_path/'session';replay=tmp_path/'replay';runtime=tmp_path/'runtime';output=tmp_path/'output'
    for path in (session/'journal',replay,runtime,output):path.mkdir(parents=True)
    originals=p.originals();monkeypatch.setattr(p,'ROOT',tmp_path)
    monkeypatch.setattr(p,'client_argv',lambda session,row:['synthetic-client',row['TRIAL_ID']])
    entries=[];receipts={};prior='0'*64;logs={k:[] for k in ('conn','dns','http','ssl')}
    missing=next(r['TRIAL_ID'] for r in originals if r['rule_id'].endswith('602') and r['planned_label']=='POSITIVE')
    mismatch=next(r['TRIAL_ID'] for r in originals if r['rule_id'].endswith('601') and r['planned_label']=='POSITIVE')
    for i,row in enumerate(originals):
        tid=row['TRIAL_ID'];rule=row['rule_id'][-3:];start=1000+i*30
        server=(f"completed {row['client_source_port']}\n".encode() if rule in ('601','602') else b'127.0.0.1 synthetic 204 synthetic\n')
        for side,raw in [('client',b'synthetic receipt'),('server',server)]:
            name=tid+'.'+side+'.txt';(session/'journal'/name).write_bytes(raw);receipts[name]=p.filehash(session/'journal'/name)
        receipt,status=p.receipt_status(row,0,server,start,start+1,int(start*1e9),int((start+1)*1e9))
        e=dict(TRIAL_ID=tid,RULE_ID=rule,condition=row['planned_label'],client_source_port=row['client_source_port'],
            campaign_id=p.CAMPAIGN,capture_session_id=p.SESSION,protocol_hash='synthetic',receipt=receipt,ACTION_STATUS=status,
            is_replacement=False,command_sha256=p.sha(p.client_argv(session,row)),start_epoch=start,end_epoch=start+1,
            start_monotonic_ns=int(start*1e9),end_monotonic_ns=int((start+1)*1e9),
            client_receipt_sha256=receipts[tid+'.client.txt'],server_receipt_sha256=receipts[tid+'.server.txt'],previous_entry_sha256=prior)
        prior=p.sha(e);entries.append(dict(payload=e,sha256=prior))
        record=dict(ts=start,uid='synthetic-'+str(i),**{'id.orig_h':'127.0.0.1','id.resp_h':'127.0.0.1','id.orig_p':row['client_source_port'],'id.resp_p':row['destination']['port']})
        if rule=='601':record.update(proto='tcp');record['id.resp_p']=65002 if tid==mismatch else row['action']['principal_value']
        if rule=='602':record.update(query=row['action']['principal_value'],qtype_name='TXT')
        if rule=='603':record.update(method='POST',uri=row['action']['principal_value'])
        if rule=='604':record.update(established=True,server_name=row['action']['principal_value'])
        if tid!=missing:logs[row['family']].append(record)
    journal=session/'journal/actions.jsonl';journal.write_bytes(b''.join(p.canonical(e)+b'\n' for e in entries));jh=p.filehash(journal)
    p.write_new(session/'journal/seal.json',dict(journal_sha256=jh,receipt_hashes=receipts,entries=40))
    p.write_new(session/'resolved_commands.json',dict(actions={r['TRIAL_ID']:p.client_argv(session,r) for r in originals}))
    state=dict(capture_exit_status=0,owned_services_closed=True,status='PRIMARY_SCHEDULE_COMPLETE',closed_journal_sha256=jh,executed_original_actions=40,replacements=0,CAMPAIGN_TRIALS_EXECUTED=40)
    p.write_new(session/'collection_state.json',state)
    indexed={}
    for family,rows in logs.items():
        path=replay/(family+'.log');path.write_text(''.join(json.dumps(r)+'\n' for r in rows))
        indexed[str((session/'zeek'/path.name).relative_to(tmp_path))]=dict(SHA256=p.filehash(path))
    monkeypatch.setattr(analysis,'verify_custody',lambda *args:(dict(journal_sha256=jh),indexed))
    analysis.analyze('synthetic',dict(session_relative_path=session,replay_relative_path=replay,runtime_relative_path=runtime),Budget(),output)
    result=p.read(output/'result.json')
    assert result['partition_equivalence'] is True
    assert result['originals']['planned_actions']==40 and result['originals']['mechanically_valid_actions']==40
    assert result['originals']['source_attributable_actions']==39 and result['originals']['evaluable_actions']==39
    assert result['originals']['concordant']==38 and result['originals']['concordant_completed_original_trial_chains']==38
    assert result['status']!='PASS'
    assert result['replacements']['planned_actions']==0 and result['replacements']['reserved_action_slots']==40
    assert result['combined']['planned_actions']==40 and result['combined']['reserved_action_slots']==80
    assert next(r for r in result['rows'] if r['TRIAL_ID']==missing)['classification']['outcome']=='UNEVALUABLE_SOURCE_NOT_OBSERVED'
    assert next(r for r in result['rows'] if r['TRIAL_ID']==mismatch)['classification']['evaluable'] is True


def test_changed_or_unapproved_hash_refused(tmp_path,monkeypatch):
    with pytest.raises(ValueError,match='authorized hash'):
        p.verify('0'*64)
    monkeypatch.setattr(p,'ROOT',tmp_path)
    out=tmp_path/'protocol';out.mkdir();monkeypatch.setattr(p,'OUT',out)
    artifact=tmp_path/'contract.txt';artifact.write_text('frozen')
    files={'contract.txt':p.filehash(artifact)}
    p.write_new(out/'integrity_manifest.json',dict(files=files,campaign_protocol_sha256=p.sha(files)))
    artifact.write_text('changed')
    with pytest.raises(ValueError,match='Frozen file changed'):
        p.verify(p.sha(files))
