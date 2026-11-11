import json
from pathlib import Path
from evidence_first_soc.cli import main
from evidence_first_soc.temporal_graph.artifacts import load
from evidence_first_soc.temporal_graph.cases import replay
from evidence_first_soc.storage import Store

FIXTURE=Path(__file__).parents[1]/'fixtures'/'temporal'/'A_clear_sequence.jsonl'

def test_graph_case_hypothesis_cli(tmp_path,capsys):
    root=tmp_path/'data'; prefix=['--data-dir',str(root)]
    assert main(prefix+['normalize',str(FIXTURE),'--source','sysmon','--sensor','lab'])==0
    capsys.readouterr()
    assert main(prefix+['graph','build',str(root/'normalized')])==0
    payload=json.loads(capsys.readouterr().out)
    assert payload['metrics']['nodes']>3
    store=Store(root); g,j=load(store); cases,hs=replay(j); cid=next(iter(cases)); hid=next(iter(hs))
    for command in [['graph','stats'],['graph','verify'],['graph','entity',g.events[0].event_id],
                    ['graph','export'],['case','list'],['case','show',cid],['case','explain',cid],
                    ['hypothesis','list',cid],['hypothesis','show',hid]]:
        assert main(prefix+command)==0
        assert json.loads(capsys.readouterr().out)
    assert main(prefix+['case','recompute',cid])==0
    capsys.readouterr()
    assert main(prefix+['graph','verify'])==0
    capsys.readouterr()
    _,j2=load(store); assert replay(j2)[0][cid].case_revision==2
    assert len(j.events)<len(j2.events)
    assert main(prefix+['case','show','../../invalid'])==1
    capsys.readouterr()
    assert main(prefix+['graph','entity','missing'])==1
    capsys.readouterr()
