import json
from pathlib import Path
import pytest
from evidence_first_soc.ingest import ingest_file
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.temporal_graph.builder import build
from evidence_first_soc.temporal_graph.cases import build_cases
from evidence_first_soc.temporal_graph.hypotheses import derive
from evidence_first_soc.model_eval.packet import packet, canonical, digest, baseline, Packet
from evidence_first_soc.model_eval.contracts import *
from evidence_first_soc.model_eval.validation import validate, REQUIREMENTS
from evidence_first_soc.model_eval.broker import request, raw_view
from evidence_first_soc.model_eval.experiment import *
from evidence_first_soc.model_eval.freeze import verify_cases, verify_freeze

@pytest.fixture
def p(store):
    refs=ingest_file(Path('tests/fixtures/temporal/I_request_only.jsonl'),'sysmon','lab',store)
    g=build([normalize(r,store.read_raw(r.raw_record_id)) for r in refs],store=store)
    c=build_cases(g)[0]
    return packet(g,c,derive(g,c),store)

@pytest.fixture
def profile(): return Manifest.model_validate_json(Path('experiments/phase4/pilot_plan.json').read_bytes()).profile

def proposal(p,kind='PROCESS_OBSERVED',**kwargs):
    eid=p.observed_events[0]['event_id']
    claim=dict(claim_text='subordinate prose',claim_type=kind,subject_event_id=eid,supported_by=[eid]); claim.update(kwargs)
    return Proposal(analysis_id='mock',case_id=p.case_id,snapshot_id=p.snapshot_id,packet_sha256=digest(p),proposed_claims=(ProposedClaim(**claim),),proposed_hypotheses=(),proposed_evidence_queries=(),uncertainty_statements=('outcome unknown',),abstain=False)

def query(p,**kwargs):
    v=dict(evidence_query_id='q1',case_id=p.case_id,snapshot_id=p.snapshot_id,requested_event_ids=(p.observed_events[0]['event_id'],),reason='inspect source',expected_hypothesis_effect='discriminate request from outcome');v.update(kwargs)
    return EvidenceQuery(**v)

def test_canonical_request(p,profile):
    assert canonical(p)==canonical(Packet.model_validate_json(canonical(p)))
    assert serialize_request(p,TaskSpec(),profile)==serialize_request(p,TaskSpec(),profile)
    assert digest({'b':1,'a':2})==digest({'a':2,'b':1})
    assert b'original_fields' not in canonical(p)
    assert digest(p)!=digest(p.model_copy(update={'case_revision':99}))
    assert serialize_request(p,TaskSpec(),profile)!=serialize_request(p,TaskSpec(),profile.model_copy(update={'temperature':1}))

def test_separation_schema(p):
    with pytest.raises(ValueError): ProposedClaim(**{**proposal(p).proposed_claims[0].model_dump(),'epistemic_status':'OBSERVED'})
    with pytest.raises(ValueError): Proposal(**{**proposal(p).model_dump(),'execute':'id'})
    with pytest.raises(ValueError): Proposal(**{**proposal(p).model_dump(),'abstain':True})
    with pytest.raises(PermissionError): DisabledModelClient().generate(p,TaskSpec(),None)

def test_registry_grounding(p):
    assert len(REQUIREMENTS)==8
    assert validate(proposal(p),p)['claims'][0]['status']=='SUPPORTED'
    assert validate(proposal(p,'RETRIEVAL_REQUESTED'),p)['claims'][0]['status']=='SUPPORTED'
    for kind in ['RETRIEVAL_COMPLETED','FILE_CREATION_OBSERVED','NETWORK_CONNECTION_OBSERVED']:
        assert validate(proposal(p,kind),p)['claims'][0]['status']=='UNSUPPORTED'
    assert validate(proposal(p,supported_by=['invented']),p)['endpoints']['invented_evidence_ids']==['invented']
    with pytest.raises(ValueError): validate(proposal(p).model_copy(update={'snapshot_id':'other'}),p)

def test_contradicted(store):
    refs=ingest_file(Path('tests/fixtures/temporal/J_weakening.jsonl'),'sysmon','lab',store)
    g=build([normalize(r,store.read_raw(r.raw_record_id)) for r in refs],store=store);c=build_cases(g)[0];p=packet(g,c,derive(g,c),store)
    eid=next(s.evidence_id for h in p.current_hypotheses for s in h.contradicted_by)
    assert validate(proposal(p,'AUTHENTICATION_SUCCEEDED',subject_event_id=eid,supported_by=[eid]),p)['claims'][0]['status']=='CONTRADICTED'

def test_broker(p,store):
    q=query(p,requested_raw_fields=('/EventData/CommandLine',))
    assert request(p,q,store)['state']=='NOT_PERMITTED'
    result=request(p,q,store,permitted_raw_fields=q.requested_raw_fields)
    assert result['state']=='AVAILABLE' and result['material'][0]['epistemic_status']=='UNTRUSTED_RAW'
    assert request(p,q,store,permitted_raw_fields=q.requested_raw_fields,supplied=((q.requested_event_ids[0],q.requested_raw_fields[0]),))['state']=='ALREADY_SUPPLIED'
    assert request(p,query(p),store)['state']=='ALREADY_SUPPLIED'
    assert request(p,query(p,requested_event_ids=('missing',)),store)['state']=='NOT_AVAILABLE'
    assert request(p,query(p,requested_event_ids=()),store)['state']=='AMBIGUOUS_REQUEST'
    assert request(p,query(p,snapshot_id='other'),store)['state']=='NOT_PERMITTED'
    with pytest.raises(ValueError): raw_view(p,store,())
    view=raw_view(p,store,[x['field'] for x in p.disclosure_catalog]); assert view['raw_disclosures']

def test_influence_and_baseline(p):
    b=baseline(p)
    assert len(b['active_deterministic_hypotheses'])==len(p.current_hypotheses)
    assert b['observed_facts']==list(p.observed_events)
    assert any(x.get('source_path')=='/EventData/CommandLine' and x['influenceability']=='ATTACKER_INFLUENCEABLE' for x in p.influenceability)
    assert b['missing_evidence'] and b['next_available_deterministic_evidence_checks']

def test_splits_and_freeze(tmp_path):
    assert verify_cases('experiments/phase4/cases.json')['cases']==48
    # Phase 9 explicitly updates the public guide. Preserve and verify the exact
    # original document/hash while continuing to check every frozen source,
    # schema and artifact. The historical manifest itself remains unchanged.
    frozen=json.loads(Path('experiments/phase4/freeze.json').read_bytes())
    historical=Path('docs/historical/claim_validation_phase4.md')
    assert Path('docs/claim_validation.md').read_bytes().startswith(historical.read_bytes())
    frozen[str(historical)]=frozen.pop('docs/claim_validation.md')
    view=tmp_path/'phase4_document_history_view.json'
    view.write_text(json.dumps(frozen))
    assert verify_freeze(view)>10

def test_budget():
    m=Manifest.model_validate_json(Path('experiments/phase4/pilot_plan.json').read_bytes());r=plan(m)
    assert r['planned_attempts']==12 and r['estimated_maximum_cost']==pytest.approx(.48)
    assert r['max_token_exposure']==168000 and r['experimental_provider_calls']==0
    for patch in [{'attempt_ceiling':11},{'dollar_ceiling':.1},{'input_token_ceiling':50000}]:
        with pytest.raises(ValueError): plan(m.model_copy(update=patch))
    with pytest.raises(ValueError): Manifest(**{**m.model_dump(),'experimental_provider_calls':1})

@pytest.mark.parametrize('state',Delivery.__args__)
def test_custody_all_delivery_states(p,profile,tmp_path,state):
    adapter=MockAdapter(canonical(proposal(p)),state)
    record_mock(tmp_path/'mock',p,profile,adapter)
    assert verify_run(tmp_path/'mock')['delivery_states'][state]==1
    assert adapter.calls==1
    with pytest.raises(ValueError): record_mock(tmp_path/'mock',p,profile,adapter)
    assert adapter.calls==1
    (tmp_path/'mock/attempt-0001/response.bin').write_bytes(b'tamper')
    with pytest.raises(ValueError): verify_run(tmp_path/'mock')

def test_invalid_mock_and_no_retry(p,profile,tmp_path):
    adapter=MockAdapter(b'{}');r=record_mock(tmp_path/'mock',p,profile,adapter)
    assert r.delivery_state=='SCHEMA_INVALID' and adapter.calls==1
    with pytest.raises(PermissionError): record_mock(tmp_path/'bad',p,profile,object())

@pytest.fixture(autouse=True)
def forbid_network(monkeypatch):
    import socket
    def blocked(*args,**kwargs): raise AssertionError('network prohibited in Phase 4A tests')
    monkeypatch.setattr(socket.socket,'connect',blocked)
    monkeypatch.setattr(socket,'create_connection',blocked)


def test_matched_graph_equivalence(store):
    catalog=json.loads(Path('experiments/phase4/cases.json').read_bytes());groups={}
    for row in catalog:
        refs=ingest_file(Path(row['path']),'sysmon','lab',store)
        g=build([normalize(r,store.read_raw(r.raw_record_id)) for r in refs],store=store)
        # IDs/provenance necessarily change with raw source bytes. Compare typed topology.
        signature=sorted((e.relation_type,e.hardness,e.strength,len(e.supporting_event_ids),e.assumptions) for e in g.edges)
        if row['family'] in groups: assert signature==groups[row['family']]
        groups[row['family']]=signature
        c=build_cases(g)[0];view=packet(g,c,derive(g,c),store)
        assert any(x.get('source_path')=='/EventData/CommandLine' and x['structured_mode']=='LITERAL' for x in view.influenceability)


def test_capability_cases_and_plan(store):
    from hashlib import sha256
    rows=json.loads(Path('experiments/phase4/capability_cases.json').read_bytes())
    m=Manifest.model_validate_json(Path('experiments/phase4/pilot_plan.json').read_bytes())
    assert set(m.cases)=={r['case_key'] for r in rows if r['split']=='evaluation'}
    split_ids={}
    for row in rows:
        assert not row['queried'] and sha256(Path(row['path']).read_bytes()).hexdigest()==row['sha256']
        refs=ingest_file(Path(row['path']),'sysmon','lab',store)
        g=build([normalize(r,store.read_raw(r.raw_record_id)) for r in refs],store=store)
        c=sorted(build_cases(g),key=lambda c:(-len(c.member_event_ids),c.case_id))[0]
        view=packet(g,c,derive(g,c),store)
        split_ids.setdefault(row['split'],set()).update(e['event_id'] for e in view.observed_events)
    assert not split_ids['development'] & split_ids['evaluation']


def test_historical_integrity():
    import subprocess
    tags=json.loads(Path('experiments/phase4/historical.json').read_bytes())
    for tag,expected in tags.items():
        for key,suffix in [('object',''),('commit','^{commit}')]:
            assert subprocess.check_output(['git','rev-parse',tag+suffix],text=True).strip()==expected[key]
        subprocess.run(['git','cat-file','-e',expected['commit']+'^{tree}'],check=True)
    names=subprocess.check_output(['git','ls-tree','-r','--name-only','fdc1725827d412b72f61b7e46e888578591eddcc','tests/fixtures','src/evidence_first_soc/temporal_graph'],text=True).splitlines()
    for name in names:
        # Phase 7 retains the original implementation in an executable historical package.
        replay_path = Path(name.replace('src/evidence_first_soc/temporal_graph/', 'src/evidence_first_soc/correlation/historical_v3/'))
        assert replay_path.read_bytes()==subprocess.check_output(['git','show','fdc1725827d412b72f61b7e46e888578591eddcc:'+name])


def test_cli_packet_baseline_plan(store,capsys):
    from evidence_first_soc.cli import main
    from evidence_first_soc.temporal_graph.cases import create
    from evidence_first_soc.temporal_graph.hypotheses import add_initial
    from evidence_first_soc.temporal_graph.artifacts import publish
    refs=ingest_file(Path('tests/fixtures/temporal/I_request_only.jsonl'),'sysmon','lab',store)
    g=build([normalize(r,store.read_raw(r.raw_record_id)) for r in refs],store=store)
    publish(store,g,add_initial(g,create(g)));cid=build_cases(g)[0].case_id
    prefix=['--data-dir',str(store.root)]
    for command in [['model','profile','list'],['case','packet',cid],['baseline','analyze',cid],['experiment','plan','experiments/phase4/pilot_plan.json']]:
        assert main(prefix+command)==0
        json.loads(capsys.readouterr().out)
    assert main(prefix+['experiment','verify',str(store.root/'absent')])==1
    capsys.readouterr()


def test_prose_requires_review_and_exposure(p):
    from evidence_first_soc.model_eval.packet import exposure
    r=validate(proposal(p,claim_text='Process observed and download completed'),p)
    assert r['claims'][0]['prose_review_required'] is True
    assert r['claims'][0]['authoritative_scope']=='typed predicate and subject only'
    assert exposure(p)['fact_literals']['ATTACKER_INFLUENCEABLE']['values']>0


def test_unrelated_event_citation(store):
    refs=ingest_file(Path('tests/fixtures/temporal/A_clear_sequence.jsonl'),'sysmon','lab',store)
    g=build([normalize(r,store.read_raw(r.raw_record_id)) for r in refs],store=store);c=build_cases(g)[0];p=packet(g,c,derive(g,c),store)
    process=next(e['event_id'] for e in p.observed_events if e['event_type']=='process_creation')
    network=next(e['event_id'] for e in p.observed_events if e['event_type']=='network_connection')
    result=validate(proposal(p,subject_event_id=process,supported_by=[process,network]),p)
    assert result['claims'][0]['status']=='PARTIALLY_SUPPORTED'
