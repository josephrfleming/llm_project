"""Origin-neutral exact replay, snapshot lifetime and evidence-integrity adversaries."""
import gzip,hashlib,json
from pathlib import Path
from unittest.mock import patch
import pytest
from test_investigation import fixture,NAMES
from evidence_first_soc.investigation import validation as legacy
from evidence_first_soc.investigation.context import select
from evidence_first_soc.investigation.broker import EvidenceBroker
from evidence_first_soc.investigation.reasoning import materialize,next_evidence
from evidence_first_soc.model_eval.packet import packet,canonical,digest
from evidence_first_soc.model_eval.validation import REQUIREMENTS

def setup(name,tmp_path):
    store,g,c,hs=fixture(name,tmp_path);p=packet(g,c,hs,store);env=select(g,c,hs);b=EvidenceBroker(g,c,env,store);cg=materialize(g,c,hs,env,next_evidence(g,c,hs,env,b));return store,g,c,p,env,b,cg

def modules():
    from evidence_first_soc import claim_validation as indexed
    return indexed

@pytest.mark.parametrize('name',NAMES)
@pytest.mark.parametrize('origin',['DETERMINISTIC','ANALYST','MODEL'])
def test_origins_and_semantics(name,origin,tmp_path):
    store,g,c,p,env,b,cg=setup(name,tmp_path); indexed=modules()
    cg=cg.model_copy(update={'nodes':tuple(n.model_copy(update={'origin':origin}) for n in cg.nodes)})
    assert indexed.validate_graph(cg,g,p,b)==legacy.validate_graph(cg,g,p,b)
    with indexed.ValidationContext(p,b) as ctx:
        for n in cg.nodes:
            if n.node_type!='CLAIM':continue
            for update in [{},{'evidence_ids':('event_'+'0'*64,)},{'evidence_ids':(n.provenance[0].raw_record_id,)},{'predicate':'RETRIEVAL_COMPLETED'},{'predicate':'SAME_PRINCIPAL'},{'predicate':'AUTHENTICATION_PRECEDED_PROCESS'},{'predicate':'PROCESS_OPENED_CONNECTION'},{'evidence_ids':()},{'provenance':(n.provenance[0].model_copy(update={'sha256':'f'*64}),)}]:
                claim=n.model_copy(update=update); assert ctx.validate_claim(claim)==legacy.validate_claim(claim,p,b)

def test_context_binding_readonly_and_stale(tmp_path):
    store,g,c,p,env,b,cg=setup('clear_sequence',tmp_path); indexed=modules(); n=next(n for n in cg.nodes if n.node_type=='CLAIM')
    with indexed.ValidationContext(p,b) as ctx:
        ctx.assert_binding(dict(ctx.binding))
        with pytest.raises(TypeError):ctx.binding['validator_version']='stale'
        for key in ctx.binding:
            bad=dict(ctx.binding);bad[key]='stale'
            with pytest.raises(ValueError,match='binding'):ctx.assert_binding(bad)
        with patch.dict(REQUIREMENTS,{'PROCESS_OBSERVED':('network_connection',)}):
            with pytest.raises(ValueError,match='stale'):ctx.validate_claim(n)
        b.graph=g.model_copy(update={'snapshot':g.snapshot.model_copy(update={'snapshot_id':'changed'})})
        with pytest.raises(ValueError,match='stale'):ctx.validate_claim(n)
    with pytest.raises(ValueError,match='closed'):ctx.validate_claim(n)

def test_raw_verification_is_never_reused_after_file_change(tmp_path):
    store,g,c,p,env,b,cg=setup('clear_sequence',tmp_path);indexed=modules();n=next(n for n in cg.nodes if n.node_type=='CLAIM')
    rid=n.provenance[0].raw_record_id;raw=store._path(rid,'.bin');data=raw.read_bytes()
    with indexed.ValidationContext(p,b) as ctx,patch.object(store,'verify',wraps=store.verify) as verify:
        assert ctx.validate_claim(n)==legacy.validate_claim(n,p,b)
        before=verify.call_count;ctx.validate_claim(n);assert verify.call_count>before
        raw.chmod(0o644);raw.write_bytes(data+b' ')
        assert ctx.validate_claim(n)==legacy.validate_claim(n,p,b)
        assert ctx.validate_claim(n)['status']=='UNRESOLVABLE'
        raw.write_bytes(data)
        assert ctx.validate_claim(n)==legacy.validate_claim(n,p,b)
        raw.unlink()
        assert ctx.validate_claim(n)==legacy.validate_claim(n,p,b)

def test_shared_batch_order_and_no_cross_case_cache(tmp_path):
    store,g,c,p,env,b,cg=setup('request_only',tmp_path);indexed=modules();base=next(n for n in cg.nodes if n.node_type=='CLAIM')
    nodes=tuple(base.model_copy(update={'node_id':f'claim_stress_{i}'}) for i in range(50)); cg=cg.model_copy(update={'nodes':nodes,'edges':()});stats={}
    assert indexed.validate_graph(cg,g,p,b,diagnostics=stats)==legacy.validate_graph(cg,g,p,b)
    assert stats['context_builds']==1
    assert indexed.validate_graph(cg.model_copy(update={'nodes':nodes[::-1]}),g,p,b)==indexed.validate_graph(cg,g,p,b)
    bad=p.model_copy(update={'snapshot_id':'other'})
    assert indexed.validate_claim(base,bad,b)==legacy.validate_claim(base,bad,b)
    bad=p.model_copy(update={'case_id':'other'})
    assert indexed.validate_claim(base,bad,b)==legacy.validate_claim(base,bad,b)

@pytest.mark.parametrize('name',['weakening','request_only','clear_sequence'])
def test_phase4_all_predicates_contradictions_and_hard_soft(name,tmp_path):
    from types import SimpleNamespace as NS
    from evidence_first_soc.model_eval.validation import validate as old
    from evidence_first_soc.model_eval.indexed_validation import validate as new
    store,g,c,p,env,b,cg=setup(name,tmp_path)
    for subject in p.observed_events:
        for kind in REQUIREMENTS:
            for refs in [(subject['event_id'],),tuple(e.edge_id for e in p.hard_relations),tuple(e.edge_id for e in p.soft_relations),('raw_'+'0'*64,)]:
                claim=NS(claim_type=kind,subject_event_id=subject['event_id'],supported_by=refs,contradicted_by=())
                proposal=NS(case_id=p.case_id,snapshot_id=p.snapshot_id,packet_sha256=digest(p),proposed_claims=(claim,),proposed_hypotheses=(),proposed_evidence_queries=())
                assert new(proposal,p)==old(proposal,p)

def test_no_cyclic_or_recursive_provenance_promotion(tmp_path):
    from pydantic import ValidationError
    from evidence_first_soc.ir import RawReference
    store,g,c,p,env,b,cg=setup('request_only',tmp_path);indexed=modules()
    base=next(n for n in cg.nodes if n.node_type=='CLAIM');edge=next(e for e in cg.edges if e.source==base.node_id)
    other=base.model_copy(update={'node_id':'claim_other'})
    cycle=(edge.model_copy(update={'edge_id':'edge_a','source':base.node_id,'target':other.node_id}),edge.model_copy(update={'edge_id':'edge_b','source':other.node_id,'target':base.node_id}))
    bad=cg.model_copy(update={'nodes':(base,other),'edges':cycle})
    result=indexed.validate_graph(bad,g,p,b);assert result==legacy.validate_graph(bad,g,p,b);assert not result['evidentially_valid']
    with pytest.raises(ValidationError):RawReference.model_validate({**base.provenance[0].model_dump(mode='json'),'parents':[base.provenance[0].model_dump(mode='json')]})

def test_frozen_artifact_integrity():
    out=Path('experiments/phase9/claim_validation_optimization_v1');manifest=out/'golden_validation_manifest.json'
    if not manifest.exists():pytest.skip('baseline still running')
    data=json.loads(manifest.read_bytes())
    for r in data['histories']:
        raw=(out/r['file']).read_bytes();assert hashlib.sha256(raw).hexdigest()==r['sha256'];assert hashlib.sha256(gzip.decompress(raw)).hexdigest()==r['semantic_sha256']


def test_context_owns_event_projection_and_binding_stays_fixed(tmp_path):
    store,g,c,p,env,b,cg=setup('request_only',tmp_path);indexed=modules();base=next(n for n in cg.nodes if n.node_type=='CLAIM')
    with indexed.ValidationContext(p,b) as ctx:
        binding=dict(ctx.binding)
        ctx.validate_claim(base)
        assert dict(ctx.binding)==binding
        with pytest.raises(TypeError):ctx._predicate.events[base.evidence_ids[0]]['event_type']='network_connection'
        with pytest.raises(TypeError):ctx._predicate.events[base.evidence_ids[0]]['raw_reference']['sha256']='f'*64


def test_cli_profile_compare_cache_and_explain_archived(tmp_path,capsys):
    from evidence_first_soc.cli import main
    from evidence_first_soc.history.navigation import Archive
    from evidence_first_soc.temporal_graph.cases import build_cases
    store,g,c,p,env,b,cg=setup('request_only',tmp_path)
    row=Archive(store).capture(g,build_cases(g),event_index=len(g.events),timestamp='2026-09-08T00:00:00+00:00')
    cid=row['cases'][0]['case']['case_id'];claim=next(n for n in row['cases'][0]['claims']['nodes'] if n['node_type']=='CLAIM')
    prefix=['--data-dir',str(store.root),'validate']
    assert main(prefix+['profile',cid])==0
    assert json.loads(capsys.readouterr().out)['rows'][0]['result']['evidentially_valid']
    assert main(prefix+['compare',g.snapshot.snapshot_id,'--legacy','--optimized'])==0
    assert json.loads(capsys.readouterr().out)['rows'][0]['VALIDATION_SEMANTIC_MISMATCH_COUNT']==0
    assert main(prefix+['cache','stats'])==0
    assert not json.loads(capsys.readouterr().out)['persistent_cache']
    assert main(prefix+['cache','stats','--reference',cid])==0
    capsys.readouterr()
    assert main(prefix+['explain',claim['node_id'],'--case-id',cid])==0
    explanation=json.loads(capsys.readouterr().out)['rows'][0]['explanation']
    assert explanation['evidence_checked']==claim['evidence_ids']
    assert explanation['result']['status']=='SUPPORTED'
    assert main(prefix+['profile','missing'])==1
    capsys.readouterr()


def test_legacy_source_policy_is_frozen():
    out=Path('experiments/phase9/claim_validation_optimization_v1');frozen=json.loads((out/'historical_freeze.json').read_bytes())['files']
    for file in ['src/evidence_first_soc/investigation/validation.py','src/evidence_first_soc/model_eval/validation.py','src/evidence_first_soc/investigation/broker.py']:
        assert hashlib.sha256(Path(file).read_bytes()).hexdigest()==frozen[file]


@pytest.mark.parametrize('observation',['OBSERVED','MODEL_INFERENCE','DERIVED_DETERMINISTIC'])
@pytest.mark.parametrize('fact',[None,False,True])
def test_observation_inference_and_absence_contradiction(observation,fact,tmp_path):
    from types import SimpleNamespace as NS
    from evidence_first_soc.model_eval.validation import validate as old
    from evidence_first_soc.model_eval.indexed_validation import validate as new
    store,g,c,p,env,b,cg=setup('weakening',tmp_path)
    subject=dict(p.observed_events[0]);subject['event_type']='authentication';subject['observation_status']=observation
    subject['facts']={} if fact is None else {'auth_success':{'status':'OBSERVED','value':fact}}
    p=p.model_copy(update={'observed_events':(subject,),'current_hypotheses':(),'hard_relations':(),'soft_relations':()})
    claim=NS(claim_type='AUTHENTICATION_SUCCEEDED',subject_event_id=subject['event_id'],supported_by=(subject['event_id'],),contradicted_by=())
    proposal=NS(case_id=p.case_id,snapshot_id=p.snapshot_id,packet_sha256=digest(p),proposed_claims=(claim,),proposed_hypotheses=(),proposed_evidence_queries=())
    result=new(proposal,p);assert result==old(proposal,p)
    expected='UNSUPPORTED' if observation!='OBSERVED' else 'UNRESOLVABLE' if fact is None else 'SUPPORTED' if fact else 'CONTRADICTED'
    assert result['claims'][0]['status']==expected
