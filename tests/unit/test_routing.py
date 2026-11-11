import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest
import yaml
from evidence_first_soc.ingest import ingest_file
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.routing.sigma import load_rules, load_rule, evaluate, evaluate_batch, DEFAULT_RULES
from evidence_first_soc.routing.models import EvaluationState as E, RoutingState as R, RoutingPolicy
from evidence_first_soc.routing.engine import route, native_temporal
from evidence_first_soc.routing.cases import build_candidate_cases
from evidence_first_soc.provenance import digest

BASE = '5b41b770-e7d6-4e86-ae28-c261dba0f301'
CORRELATION = '5b41b770-e7d6-4e86-ae28-c261dba0f304'


def process(index=0, **fields):
    result = {'EventID':1,'Computer':'fixture-host','EventData':{
        'UtcTime':(datetime(2026,1,2,tzinfo=timezone.utc)+timedelta(seconds=index)).isoformat(),
        'ProcessGuid':f'process-{index}','Image':r'C:\Windows\powershell.exe',
        'ParentImage':r'C:\Windows\explorer.exe','CommandLine':'powershell -enc Zml4dHVyZQ==','User':'fixture-user'}}
    result['EventData'].update(fields)
    return result


def ingest(store,tmp_path,objects,source='sysmon',sensor='lab',name='events'):
    path=tmp_path / (name+'.jsonl')
    path.write_text(''.join(json.dumps(o)+'\n' for o in objects))
    refs=ingest_file(path,source,sensor,store)
    return [normalize(r,store.read_raw(r.raw_record_id)) for r in refs]


def custom_rule(tmp_path,selection,condition='s',category='process_creation'):
    path=tmp_path/'custom.yml'
    path.write_text(yaml.safe_dump({'id':BASE,'title':'Fixture','date':'2026-09-07','logsource':{'category':category},'detection':{'s':selection,'condition':condition}}))
    return load_rule(path)


def test_rules_provenance():
    rules=load_rules()
    assert len(rules)==4
    for r in rules:
        ref=r.reference
        assert ref.status=='SUPPORTED'
        assert ref.sha256==digest((DEFAULT_RULES/ref.source_path).read_bytes())
        assert ref.rule_version=='2026-09-07'
        assert ref.parser_version=='pySigma/0.11.23'
        assert ref.binding_version and ref.implementation_version and ref.ruleset_snapshot


def test_match_nonmatch_missing_malformed(store,tmp_path):
    events=ingest(store,tmp_path,[process(0),process(1,CommandLine='powershell Get-Date'),process(2,CommandLine=None),process(3,CommandLine=False)])
    rule=next(r for r in load_rules() if r.reference.rule_id==BASE)
    assert [evaluate(rule,e).state for e in events]==[E.MATCH,E.NO_MATCH,E.INDETERMINATE_MISSING_FIELD,E.MALFORMED_INPUT]
    assert evaluate(rule,events[2]).unavailable_fields==['CommandLine']
    assert evaluate(rule,events[3]).malformed_fields==['CommandLine']
    assert evaluate(rule,{'broken':True}).state==E.MALFORMED_INPUT
    runs=[route([e],load_rules(),store) for e in events]
    assert [r.candidates[0].routing_decision for r in runs]==[R.INVESTIGATE,R.IGNORE,R.INSUFFICIENT_EVIDENCE,R.INSUFFICIENT_EVIDENCE]
    assert not build_candidate_cases(runs[1])


@pytest.mark.parametrize('selection,command,expected',[
    ({'CommandLine':'PowerShell Get-Date'},'powershell get-date',E.MATCH),
    ({'CommandLine|contains':'Get-Date'},'powershell Get-Date',E.MATCH),
    ({'CommandLine|startswith':'powershell'},'powershell Get-Date',E.MATCH),
    ({'CommandLine|endswith':'Get-Date'},'powershell Get-Date',E.MATCH),
    ({'CommandLine':['Get-Date','Get-Host']},'Get-Host',E.MATCH),
    ([{'CommandLine':'Get-Date'},{'CommandLine':'Get-Host'}],'Get-Host',E.MATCH),
    ({'CommandLine|startswith':'powershell'},'cmd powershell',E.NO_MATCH),
    ({'CommandLine|endswith':'Get-Date'},'Get-Date later',E.NO_MATCH),
])
def test_subset(store,tmp_path,selection,command,expected):
    rule=custom_rule(tmp_path,selection)
    assert rule.reference.status=='SUPPORTED'
    assert evaluate(rule,ingest(store,tmp_path,[process(CommandLine=command)])[0]).state==expected


def test_boolean_false_is_present(store,tmp_path):
    rule=custom_rule(tmp_path,{'AuthenticationSuccess':False},category='authentication')
    events=ingest(store,tmp_path,[{'_path':'ssh','ts':1767312000,'auth_success':False},{'_path':'ssh','ts':1767312001,'auth_success':True},{'_path':'ssh','ts':1767312002}],source='zeek')
    assert [evaluate(rule,e).state for e in events]==[E.MATCH,E.NO_MATCH,E.INDETERMINATE_MISSING_FIELD]


def test_not_and_or_missing_conservative(store,tmp_path):
    path=tmp_path/'boolean.yml'
    path.write_text(yaml.safe_dump({'id':BASE,'title':'Boolean','logsource':{'category':'process_creation'},'detection':{'s':{'Image|endswith':'powershell.exe'},'other':{'CommandLine':'allowed'},'condition':'s and not other'}}))
    rule=load_rule(path)
    events=ingest(store,tmp_path,[process(),process(1,CommandLine='allowed'),process(2,CommandLine=None)])
    assert [evaluate(rule,e).state for e in events]==[E.MATCH,E.NO_MATCH,E.INDETERMINATE_MISSING_FIELD]
    text=path.read_text().replace('s and not other','s or other')
    path.write_text(text)
    assert evaluate(load_rule(path),events[2]).state==E.INDETERMINATE_MISSING_FIELD


@pytest.mark.parametrize('selection',[
    {'CommandLine|re':'.*'}, {'CommandLine|base64':'test'}, {'CommandLine|all':['x','y']},
    {'UnmappedField':'x'}, {'Image':'*.exe'}, {'DestinationPort':'443'}, {'Image':None},
])
def test_unsupported(store,tmp_path,selection):
    rule=custom_rule(tmp_path,selection)
    assert rule.reference.status=='UNSUPPORTED'
    assert rule.reference.diagnostic.code=='UNSUPPORTED_RULE'
    assert evaluate(rule,ingest(store,tmp_path,[process()])[0]).state==E.UNSUPPORTED_RULE
    assert route(ingest(store,tmp_path,[process(1)],name='other'),load_rules(tmp_path/'custom.yml'),store).candidates[0].routing_decision==R.INSUFFICIENT_EVIDENCE


@pytest.mark.parametrize('text',['[broken','[]','title: a\ntitle: b','id: nope\ntitle: X\nlogsource: {category: process_creation}\ndetection: {s: {Image: test}, condition: absent}',
    'id: 5b41b770-e7d6-4e86-ae28-c261dba0f301\ntitle: X\nlogsource: {category: process_creation}\ndetection: {s: {Image: test}, condition: "s and ("}'])
def test_malformed_rule(tmp_path,text):
    path=tmp_path/'bad.yml'; path.write_text(text)
    rule=load_rule(path)
    assert rule.reference.status=='MALFORMED'
    assert rule.reference.diagnostic.code=='MALFORMED_RULE'
    assert evaluate(rule,{}).state==E.UNSUPPORTED_RULE


def test_temporal_and_benign(store,tmp_path):
    parent=process(0,Image=r'C:\Windows\explorer.exe',CommandLine='explorer')
    child=process(1,ParentProcessGuid='process-0',CommandLine='powershell Get-Date')
    net=process(2,ProcessGuid='process-1',DestinationIp='192.0.2.10',DestinationPort=443); net['EventID']=3
    events=ingest(store,tmp_path,[parent,child,net])
    signals=native_temporal(events,RoutingPolicy())
    assert {'parent_process','process_network_connection'} <= {s.value for s in signals}
    assert all(s.time_start <= s.time_end and s.derivation_sha256 for s in signals)
    assert not native_temporal(events,RoutingPolicy(window_seconds=0))
    run=route(events,load_rules(),store)
    assert any(c.routing_decision==R.INVESTIGATE and any(s.kind=='disagreement_signal' for s in c.signals) for c in run.candidates)
    assert all(not c.sigma_matches for c in run.candidates)


def test_rarity_history_protection_disagreement(store,tmp_path):
    event=ingest(store,tmp_path,[process(60)])[0]
    history=ingest(store,tmp_path,[process(i,Image=r'C:\Windows\notepad.exe',CommandLine='notepad') for i in range(20)],name='history')
    small=route([event],load_rules(),store,history=history[:2]).candidates[0]
    assert all(s.value.endswith('INSUFFICIENT_HISTORY') and s.weight==0 for s in small.rarity_signals)
    candidate=route([event],load_rules(),store,history=history).candidates[0]
    assert any(s.value=='executable_on_host:FIRST_SEEN' and s.count==0 and s.population==20 for s in candidate.rarity_signals)
    common=ingest(store,tmp_path,[process(i) for i in range(20)],name='common')
    candidate=route([event],load_rules(),store,history=common).candidates[0]
    assert any(s.value=='executable_on_host:LOW' for s in candidate.rarity_signals)
    assert any(s.kind=='disagreement_signal' for s in candidate.signals)
    assert candidate.routing_decision==R.INVESTIGATE
    assert len(candidate.provenance)==21
    future=ingest(store,tmp_path,[process(90+i) for i in range(20)],name='future')
    assert all(s.population==0 for s in route([event],load_rules(),store,history=future).candidates[0].rarity_signals)


def test_correlation_threshold_window_sensor(store,tmp_path):
    rules=load_rules()
    events=ingest(store,tmp_path,[process(0),process(30),process(60),process(121)])
    evs=evaluate_batch(rules,events)
    states=[next(e for e in evs[event.event_id] if e.rule.rule_id==CORRELATION).state for event in events]
    assert states==[E.NO_MATCH,E.NO_MATCH,E.MATCH,E.NO_MATCH]
    changed=ingest(store,tmp_path,[process(59)],sensor='other',name='other')
    evs=evaluate_batch(rules,events[:2]+changed)
    assert all(e.state!=E.MATCH for values in evs.values() for e in values if e.rule.rule_id==CORRELATION)
    missing=process(59); del missing['Computer']
    incomplete=ingest(store,tmp_path,[missing],name='incomplete')
    evs=evaluate_batch(rules,events[:3]+incomplete)
    value=next(e for e in evs[events[2].event_id] if e.rule.rule_id==CORRELATION)
    assert value.state==E.INDETERMINATE_MISSING_FIELD and 'Computer' in value.unavailable_fields


def test_replay_ids_raw_retention_and_cases(store,tmp_path):
    events=ingest(store,tmp_path,[process(0),process(1,CommandLine='powershell Get-Date')])
    raw_before={p.name:p.read_bytes() for p in (store.root/'raw').glob('*')}
    run=route(events,load_rules(),store)
    assert run==route(list(reversed(events)),load_rules(),store)
    assert {p.name:p.read_bytes() for p in (store.root/'raw').glob('*')}==raw_before
    cases=build_candidate_cases(run)
    assert len(cases)==1
    assert cases[0].candidate_ids==[cases[0].candidates[0].candidate_id]
    assert {e.event_id for e in cases[0].case.events}==set(cases[0].candidates[0].source_event_ids)
    assert cases[0].candidates[0].routing_reasons and cases[0].candidates[0].sigma_matches
    altered=route(events,load_rules(),store,RoutingPolicy(rule_weight=6))
    assert altered.candidates[0].candidate_id!=run.candidates[0].candidate_id
    payload=events[0].model_dump(mode='json'); payload['facts']['image']['value']='tampered'
    with pytest.raises(ValueError,match='raw replay'):
        route([payload],load_rules(),store)
    with pytest.raises(ValueError,match='duplicate'):
        route(events,load_rules(),store,history=events)
    with pytest.raises(ValueError,match='max_events'):
        route(events,load_rules(),store,RoutingPolicy(max_events=1))


def test_sensor_severity_controls(store,tmp_path):
    events=ingest(store,tmp_path,[{'timestamp':'2026-01-02T00:00:00Z','event_type':'alert','alert':{'severity':s}} for s in (1,3,None,'1')],source='suricata')
    # Use a process-only rule to avoid unrelated network field requirements.
    rules=load_rules(DEFAULT_RULES/'powershell.yml')
    states=[route([event],rules,store).candidates[0].routing_decision for event in events]
    assert states==[R.INVESTIGATE,R.RETAIN,R.INSUFFICIENT_EVIDENCE,R.INSUFFICIENT_EVIDENCE]


def test_fixture_corpus_counterparts(store):
    path=Path(__file__).resolve().parents[1]/'fixtures/routing/sysmon.jsonl'
    refs=ingest_file(path,'sysmon','lab',store)
    events=[normalize(r,store.read_raw(r.raw_record_id)) for r in refs]
    results=evaluate_batch(load_rules(),events)
    def state(index,suffix):
        return next(e.state for e in results[events[index].event_id] if e.rule.rule_id.endswith(suffix))
    assert state(0,'301')==E.MATCH and state(3,'301')==E.NO_MATCH
    assert state(4,'302')==E.MATCH and state(5,'302')==E.NO_MATCH
    assert state(6,'303')==E.MATCH and state(7,'303')==E.NO_MATCH
    assert state(2,'304')==E.MATCH and state(1,'304')==E.NO_MATCH


def test_authentication_sequence_and_control(store,tmp_path):
    auth=process(0); auth['EventID']=4624
    child=process(1,CommandLine='powershell Get-Date')
    events=ingest(store,tmp_path,[auth,child])
    assert any(s.value=='authentication_then_process' for s in native_temporal(events,RoutingPolicy()))
    other=ingest(store,tmp_path,[process(2,User='other-user')],name='other')
    assert not native_temporal([events[0]]+other,RoutingPolicy())


def test_alert_network_sequence_and_control(store,tmp_path):
    objects=[{'timestamp':'2026-01-02T00:00:00Z','event_type':'alert','dest_ip':'192.0.2.10','dest_port':443,'alert':{'severity':1}},
             {'timestamp':'2026-01-02T00:00:01Z','event_type':'flow','dest_ip':'192.0.2.10','dest_port':443},
             {'timestamp':'2026-01-02T00:00:02Z','event_type':'flow','dest_ip':'192.0.2.11','dest_port':443}]
    events=ingest(store,tmp_path,objects,source='suricata')
    assert any(s.value=='alert_matching_destination' for s in native_temporal(events[:2],RoutingPolicy()))
    assert not native_temporal([events[0],events[2]],RoutingPolicy())


def test_all_rarity_types_and_common_controls(store,tmp_path):
    history_objects=[process(i,ParentImage=r'C:\Windows\explorer.exe',DestinationIp='192.0.2.1',DestinationPort=443) for i in range(20)]
    history=ingest(store,tmp_path,history_objects,name='history')
    rare=ingest(store,tmp_path,[process(30,Image=r'C:\Tools\new.exe',ParentImage=r'C:\Tools\parent.exe',User='new-user',DestinationIp='192.0.2.2',DestinationPort=4444)],name='rare')
    common=ingest(store,tmp_path,[process(31,DestinationIp='192.0.2.1',DestinationPort=443)],name='common')
    rare_signals=route(rare,load_rules(),store,history=history).candidates[0].rarity_signals
    common_signals=route(common,load_rules(),store,history=history).candidates[0].rarity_signals
    assert len(rare_signals)==5 and all(s.value.endswith(':FIRST_SEEN') for s in rare_signals)
    assert len(common_signals)==5 and all(s.value.endswith(':LOW') for s in common_signals)


@pytest.mark.parametrize('field,value',[('DestinationPort',False),('DestinationPort',65536),('DestinationIp','invalid'),('CommandLine',[]),('Image','')])
def test_malformed_bindings_not_benign(store,tmp_path,field,value):
    event=ingest(store,tmp_path,[process(**{field:value})])[0]
    assert route([event],load_rules(),store).candidates[0].routing_decision==R.INSUFFICIENT_EVIDENCE


def test_rule_change_changes_identity(store,tmp_path):
    events=ingest(store,tmp_path,[process()])
    path=tmp_path/'rule.yml'; path.write_bytes((DEFAULT_RULES/'powershell.yml').read_bytes())
    old=route(events,load_rules(path),store)
    path.write_bytes(path.read_bytes()+b'\n# new revision\n')
    new=route(events,load_rules(path),store)
    assert old.candidates[0].candidate_id!=new.candidates[0].candidate_id
    assert old.candidates[0].sigma_matches[0].rule.sha256!=new.candidates[0].sigma_matches[0].rule.sha256


@pytest.mark.parametrize('change',[
    {'type':'temporal'}, {'group-by':['User']}, {'condition':{'gt':2}}, {'timespan':'48h'},
    {'rules':['missing']}, {'aliases':{}},
])
def test_unsupported_correlation(tmp_path,change):
    obj=yaml.safe_load((DEFAULT_RULES/'repeated_shell.yml').read_bytes()); obj['correlation'].update(change)
    path=tmp_path/'correlation.yml'; path.write_text(yaml.safe_dump(obj))
    rule=load_rules(path)[0]
    assert rule.reference.status=='UNSUPPORTED'


def test_missing_observation_not_benign_when_no_applicable_rule(store,tmp_path):
    event=ingest(store,tmp_path,[process(CommandLine=None)])[0]
    assert route([event],load_rules(DEFAULT_RULES/'network.yml'),store).candidates[0].routing_decision==R.INSUFFICIENT_EVIDENCE


@pytest.mark.parametrize('condition',['1 of absent*','all of absent*','s | count() > 2'])
def test_empty_selector_and_legacy_aggregation_closed(tmp_path,condition):
    rule=custom_rule(tmp_path,{'Image':'test'},condition)
    assert rule.reference.status in ('UNSUPPORTED','MALFORMED')
    assert evaluate(rule,{}).state==E.UNSUPPORTED_RULE


def test_missing_time_and_malformed_identity_no_temporal_signal(store,tmp_path):
    parent=process(0,ProcessGuid='')
    child=process(1,ParentProcessGuid='')
    events=ingest(store,tmp_path,[parent,child])
    assert not native_temporal(events,RoutingPolicy())
    absent=ingest(store,tmp_path,[process(2,UtcTime=None)],name='missing-time')
    assert not native_temporal(events+absent,RoutingPolicy())
    assert route(absent,load_rules(),store).candidates[0].routing_decision==R.INSUFFICIENT_EVIDENCE


def test_repeated_native_signal_counterpart(store,tmp_path):
    events=ingest(store,tmp_path,[process(0),process(1),process(2)])
    assert not any(s.value=='repeated_executable' for s in native_temporal(events[:2],RoutingPolicy()))
    repeated=[s for s in native_temporal(events,RoutingPolicy()) if s.value=='repeated_executable']
    assert len(repeated)==1 and repeated[0].count==3
