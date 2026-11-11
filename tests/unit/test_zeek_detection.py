"""Frozen synthetic contracts only. No telemetry or external calls."""
import json
from pathlib import Path
import pytest
from evidence_first_soc.zeek_detection.rules import load,evaluate,verify_match,State,ROOT,frozen_hash
from evidence_first_soc.zeek_detection.executor import DetectionExecutor
from evidence_first_soc.zeek_native.layer import Scope,read_records,digest,trace_raw

FIXTURES=[f for p in sorted((ROOT/'tests/fixtures/zeek_detection').glob('*.json')) for f in json.loads(p.read_text())]
RULES={r.loaded.reference.rule_id:r for r in load()}


def observation(tmp_path,fixture):
    path=tmp_path/(fixture['source_family']+'.log')
    path.write_text(json.dumps(fixture['record'])+'\n')
    return next(read_records(path,Scope(sensor='synthetic',capture=fixture['fixture_id'])))

@pytest.mark.parametrize('fixture',FIXTURES,ids=lambda f:f['fixture_id'])
def test_frozen_expectation(tmp_path,fixture):
    o=observation(tmp_path,fixture);r=evaluate(RULES[fixture['rule_id']],o)
    assert r.applicability.value==fixture['expected_applicability']
    assert r.predicate==fixture['expected_predicate']
    if r.predicate=='MATCH':
        assert verify_match(RULES[fixture['rule_id']],o,r,tmp_path)['status']=='OBSERVATION_SATISFIES_RULE'
    if r.applicability!=State.APPLICABLE:assert not r.predicate_evaluated

@pytest.mark.parametrize('fixture',[f for f in FIXTURES if f['category']=='TRUE_POSITIVE_FIXTURE'],ids=lambda f:f['fixture_id'])
def test_forged_fact_cannot_match(tmp_path,fixture):
    o=observation(tmp_path,fixture);rule=RULES[fixture['rule_id']];field=rule.contract['required_fields'][0]
    facts=dict(o.facts);facts[field]=facts[field].model_copy(update={'source_path':'opaque_field'})
    with pytest.raises(ValueError,match='binding'):evaluate(rule,o.model_copy(update={'facts':facts}))
    r=evaluate(rule,o);p=tmp_path/(fixture['source_family']+'.log');p.write_text('{}\n')
    with pytest.raises(ValueError,match='changed'):verify_match(rule,o,r,tmp_path)


def test_source_sensor_scope(tmp_path):
    from dataclasses import replace
    f=FIXTURES[0];o=observation(tmp_path,f);r=RULES[f['rule_id']]
    assert evaluate(r,o,sensor_family='sysmon').applicability==State.LOGSOURCE
    c=dict(r.contract,sensor_ids=['different-sensor'])
    assert evaluate(replace(r,contract=c),o).applicability==State.SENSOR

@pytest.mark.parametrize('text,expected',[
    ('bad: [',State.MALFORMED),
    ('id: a841b770-e7d6-4e86-ae28-c261dba0f999\ntitle: unsupported\nlogsource:\n  category: dns_transaction\ndetection:\n  s:\n    query|re: x\n  condition: s\n',State.UNSUPPORTED),
    ('id: a841b770-e7d6-4e86-ae28-c261dba0f999\ntitle: unsupported\nlogsource:\n  category: dns_transaction\ndetection:\n  s:\n    query: x\n  condition: s\n',State.UNSUPPORTED)])
def test_invalid_rule(tmp_path,text,expected):
    p=tmp_path/'bad.yml';p.write_text(text);rule=load(p,verify_freeze=False)[0]
    assert evaluate(rule,observation(tmp_path,FIXTURES[0])).applicability==expected


def run(tmp_path,order,chunk):
    tmp_path.mkdir();sources={};observations=[]
    for n,f in enumerate(f for f in FIXTURES if f['category'] in ('TRUE_POSITIVE_FIXTURE','NEAR_NEGATIVE_FIXTURE')):
        sub=tmp_path/str(n);sub.mkdir();o=observation(sub,f)
        # Same family files require unique source-file identities for inventory binding.
        path=sub/(f['source_family']+'.log');name=str(n)+'-'+path.name
        observations.extend(read_records(path,o.raw.scope,source_file=name));sources[name]=digest(path.read_bytes())
    if order=='reverse':observations.reverse()
    if order=='interleaved':observations=observations[::2]+observations[1::2]
    e=DetectionExecutor(tmp_path/'state.sqlite',sources=sources);e.ingest(observations,chunk);hashes=e.execute()
    assert e.db.execute("SELECT count(*) FROM native_results WHERE predicate='MATCH'").fetchone()[0]==6
    assert e.db.execute("SELECT count(*) FROM routing WHERE state='INVESTIGATE'").fetchone()[0]==6
    assert e.db.execute('SELECT count(*) FROM case_final').fetchone()[0]==12
    assert e.db.execute('SELECT max(size) FROM case_final').fetchone()[0]==1
    e.seal();e.close();return hashes


def test_rule_routing_case_partition_invariance(tmp_path):
    hashes=[run(tmp_path/str(i),order,chunk) for i,(order,chunk) in enumerate([('natural',100),('natural',250),('reverse',500),('interleaved',1000)])]
    assert all(h==hashes[0] for h in hashes)


def test_same_uid_does_not_imply_match(tmp_path):
    from evidence_first_soc.zeek_native.layer import SourceIndex
    positive=next(f for f in FIXTURES if f['category']=='TRUE_POSITIVE_FIXTURE' and f['source_family']=='dns')
    negative=next(f for f in FIXTURES if f['category']=='NEAR_NEGATIVE_FIXTURE' and f['source_family']=='dns')
    p=tmp_path/'dns.log';p.write_text(''.join(json.dumps(f['record'])+'\n' for f in (positive,negative)))
    a,b=list(read_records(p,Scope(sensor='synthetic',capture='same-capture')))
    idx=SourceIndex(tmp_path/'source.sqlite');idx.add([a,b]);idx.finish()
    ref=idx.db.execute("SELECT id FROM refs WHERE kind='ZEEK_CONNECTION'").fetchone()[0]
    assert len(idx.page(ref)['records'])==2
    r=RULES[positive['rule_id']]
    assert evaluate(r,a).predicate=='MATCH' and evaluate(r,b).predicate=='NO_MATCH'
    idx.close()


def test_matching_same_connection_records_do_not_merge_cases(tmp_path):
    # These exact positive and unknown-field records were frozen before real evaluation.
    fixtures=[next(f for f in FIXTURES if f['category']==category and f['source_family']=='dns')
              for category in ('TRUE_POSITIVE_FIXTURE','UNKNOWN_FIELD_PARTIAL')]
    p=tmp_path/'dns.log';p.write_text(''.join(json.dumps(f['record'])+'\n' for f in fixtures))
    rows=list(read_records(p,Scope(sensor='synthetic',capture='shared-matching-connection')))
    e=DetectionExecutor(tmp_path/'same.sqlite',sources={'dns.log':digest(p.read_bytes())})
    e.ingest(rows,1);e.execute()
    assert e.db.execute("SELECT count(*) FROM refs WHERE kind='ZEEK_CONNECTION'").fetchone()[0]==1
    assert e.db.execute("SELECT count(*) FROM native_results WHERE predicate='MATCH'").fetchone()[0]==2
    assert e.db.execute('SELECT count(*) FROM case_final').fetchone()[0]==2
    assert e.db.execute('SELECT max(size) FROM case_final').fetchone()[0]==1
    assert dict(e.db.execute('SELECT state,count(*) FROM routing GROUP BY state'))=={'INVESTIGATE':1,'INSUFFICIENT_EVIDENCE':1}
    e.close()


def test_freeze_integrity():
    assert len(frozen_hash())==64 and len(RULES)==6
