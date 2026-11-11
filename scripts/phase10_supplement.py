"""Freeze additional stored graph bundles with the unchanged Phase-9 oracle."""
import json,gzip
from pathlib import Path
from phase10_baseline import OUT,sha,write
from phase10_benchmark import legacy_build
from evidence_first_soc.temporal_graph.models import Graph
from evidence_first_soc.storage import Store
from evidence_first_soc.model_eval.packet import canonical
from evidence_first_soc.correlation.policies import bind,policy_name
m=json.loads((OUT/'golden_graph_manifest.json').read_bytes());known={r['semantic_sha256'] for r in m['graphs']};rows=[]
for p in sorted(Path('build').glob('**/graphs/*/graph.json')):
    g=Graph.model_validate_json(p.read_bytes());h=sha(canonical(g));store=Store(p.parent.parent.parent)
    rebuilt=bind(legacy_build(g.events,g.candidates,store=store,time_evidence=dict(g.times)),policy_name(g))
    assert rebuilt==g
    if h not in known:
        target=OUT/'golden'/(h+'.json.gz');target.write_bytes(gzip.compress(canonical(g),compresslevel=1,mtime=0));known.add(h)
        rows.append(dict(file=str(target.relative_to(OUT)),semantic_sha256=h,sha256=sha(target.read_bytes()),snapshot=g.snapshot.model_dump(mode='json'),events=len(g.events),nodes=len(g.nodes),edges=len(g.edges),store=str(store.root),sources=[str(p)]))
write('supplemental_graph_manifest.json',dict(graphs=rows,reason='Existing graph bundles outside archive history directory; verified against unchanged Phase-9 builder and binding after primary seal. No newly generated expected semantics.',PROVIDER_CALLS=0))
print('additional snapshots',len(rows))
