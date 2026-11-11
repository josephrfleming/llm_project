import json
from pathlib import Path
import pytest
import jsonschema
from evidence_first_soc.cli import main
from evidence_first_soc.routing.models import Candidate, RoutingRun, RoutingPolicy
from evidence_first_soc.routing.cases import CandidateCase
from evidence_first_soc.routing.artifacts import replay
from evidence_first_soc.storage import Store

ROOT=Path(__file__).resolve().parents[2]


def test_routing_cli_replay_and_tamper(tmp_path,capsys):
    root=tmp_path/'data'; args=['--data-dir',str(root)]
    fixture=ROOT/'tests/fixtures/routing/sysmon.jsonl'
    assert main(args+['rules','validate'])==0
    assert main(args+['rules','list'])==0
    assert main(args+['normalize',str(fixture),'--source','sysmon','--sensor','lab'])==0
    capsys.readouterr()
    assert main(args+['route',str(root/'normalized')])==0
    output=json.loads(capsys.readouterr().out)
    manifest=Path(output['manifest'])
    first=manifest.read_bytes()
    assert output['metrics']['candidate_count']==8
    assert main(args+['route',str(root/'normalized')])==0
    assert manifest.read_bytes()==first
    capsys.readouterr()
    assert main(args+['replay-routing',str(manifest)])==0
    assert json.loads(capsys.readouterr().out)['deterministic_replay_agreement']==1.0
    cid=output['candidate_ids'][0]
    assert main(args+['candidate','show',cid])==0
    shown=json.loads(capsys.readouterr().out)
    assert shown['candidate_id']==cid and shown['provenance']
    assert main(args+['candidate','explain',cid])==0
    assert json.loads(capsys.readouterr().out)['routing_reasons']
    run=RoutingRun.model_validate_json(first)
    assert run.metrics['provenance_completeness']==1.0
    assert list((manifest.parent/'cases').glob('*.json'))
    jsonschema.validate(run.model_dump(mode='json'),RoutingRun.model_json_schema())
    # A raw change invalidates replay; no candidate output is trusted in isolation.
    raw=root/'raw'/(run.events[0].raw_reference.raw_record_id+'.bin')
    raw.chmod(0o644); raw.write_bytes(b'tampered')
    assert main(args+['replay-routing',str(manifest)])==1
    assert main(args+['candidate','show',cid])==1
    assert main(args+['candidate','show','../../escape'])==1


@pytest.mark.parametrize('target',['rule','manifest'])
def test_bundle_integrity(tmp_path,capsys,target):
    root=tmp_path/'data'; args=['--data-dir',str(root)]
    assert main(args+['normalize',str(ROOT/'tests/fixtures/routing/sysmon.jsonl'),'--source','sysmon','--sensor','lab'])==0
    capsys.readouterr()
    assert main(args+['route',str(root/'normalized')])==0
    manifest=Path(json.loads(capsys.readouterr().out)['manifest'])
    path=next((manifest.parent/'rules').glob('*.yml')) if target=='rule' else manifest
    path.chmod(0o644)
    if target=='rule':
        path.write_bytes(path.read_bytes()+b'\n# changed rule\n')
    else:
        payload=json.loads(path.read_bytes()); payload['candidates'][0]['routing_reasons']=['tampered']
        path.write_text(json.dumps(payload))
    with pytest.raises(ValueError,match='replay mismatch'):
        replay(manifest,Store(root))


@pytest.mark.parametrize('name,model',[('candidate',Candidate),('routing_run',RoutingRun),('routing_policy',RoutingPolicy),('candidate_case',CandidateCase)])
def test_phase2_schemas(name,model):
    schema=json.loads((ROOT/f'schemas/{name}.schema.json').read_text())
    assert schema==model.model_json_schema()
    jsonschema.Draft202012Validator.check_schema(schema)


def test_recorded_integrity_report():
    import runpy
    check=runpy.run_path(str(ROOT/'scripts/check_routing_integrity.py'))
    assert check['validate']()==json.loads((ROOT/'tests/fixtures/routing/validation_expected.json').read_text())
