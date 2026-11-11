"""Offline Phase-3 engineering measurements and raw/routing/graph/case replay."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
import platform
from evidence_first_soc.storage import Store
from evidence_first_soc.ingest import ingest_file
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.routing.engine import route
from evidence_first_soc.routing.sigma import load_rules, DEFAULT_RULES
from evidence_first_soc.routing.artifacts import save_run
from evidence_first_soc.temporal_graph.builder import build, canonical
from evidence_first_soc.temporal_graph.cases import build_cases, create
from evidence_first_soc.temporal_graph.hypotheses import add_initial
from evidence_first_soc.temporal_graph.artifacts import publish, verify


def validate():
    fixture=Path(__file__).resolve().parents[1]/'tests/fixtures/temporal/A_clear_sequence.jsonl'
    rows=[json.loads(line) for line in fixture.read_text().splitlines()]
    measurements=[]
    with TemporaryDirectory(prefix='soc-phase3-') as directory:
        root=Path(directory)
        for count in (30,300,900):
            store=Store(root/str(count)); data=[]
            for i in range(count//3):
                for row in rows:
                    r=json.loads(json.dumps(row)); r['Computer']=f'host-{i}'
                    r['EventData']['MachineGuid']=f'machine-{i}'
                    data.append(r)
            path=root/f'{count}.jsonl'; path.write_text(''.join(json.dumps(r)+'\n' for r in data))
            references=ingest_file(path,'sysmon','benchmark',store)
            events=[normalize(r,store.read_raw(r.raw_record_id)) for r in references]
            raw_before=b''.join(store.read_raw(r.raw_record_id) for r in references)
            start=perf_counter(); run=route(events,load_rules(),store); routing_seconds=perf_counter()-start
            start=perf_counter(); graph=build(events,run.candidates,store=store); graph_seconds=perf_counter()-start
            start=perf_counter(); cases=build_cases(graph); grouping_seconds=perf_counter()-start
            assert len(cases)==count//3
            assert graph==build(list(reversed(events)),list(reversed(run.candidates)),store=store)
            assert cases==build_cases(graph)
            assert raw_before==path.read_bytes()==b''.join(store.read_raw(r.raw_record_id) for r in references)
            measurements.append(dict(events=count,phase2_routing_seconds=round(routing_seconds,6),
                graph_construction_seconds=round(graph_seconds,6),candidate_to_case_grouping_seconds=round(grouping_seconds,6),
                cases=len(cases),candidates=len(run.candidates),**graph.metrics))
            if count==30:
                manifest=save_run(run,DEFAULT_RULES,store)
                journal=add_initial(graph,create(graph)); publish(store,graph,journal,manifest)
                integrity=verify(store,graph,journal)
    return {'python':platform.python_version(),'measurements':measurements,'integrity':integrity,
        'all_sizes_raw_bytes_unchanged':True,'all_sizes_graph_and_case_replay':True,
        'scope':'single local fixture run; engineering validation, not scalability proof'}

if __name__=='__main__':
    print(json.dumps(validate(),indent=2,sort_keys=True))
