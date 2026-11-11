"""10,000-event performance-only snapshot, no truth or quality labels."""
import json,pickle,socket
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from phase8_baseline import write,sha
from validate_phase6 import NOW
from evidence_first_soc.ingest import ingest_file
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.storage import Store

def main():
    values=pickle.loads(Path('build/phase7/HISTORY_H_LARGE_FIXTURE.pickle').read_bytes()); groups=defaultdict(list)
    for event in values[0].events: groups[event.source].append(event.original_fields)
    root=Path('build/phase8/performance_10000');root.mkdir(exist_ok=True);store=Store(root/'store');events=[];sources={}
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
      for source,rows in sorted(groups.items()):
        path=root/(source+'.jsonl');path.write_text(''.join(json.dumps(row,sort_keys=True)+'\n' for row in rows+rows));sources[source]=sha(path.read_bytes())
        with patch('evidence_first_soc.ingest.now',return_value=NOW): refs=ingest_file(path,source,'performance-'+source,store)
        events.extend(normalize(r,store.read_raw(r.raw_record_id)) for r in refs)
    assert len(events)==10000
    Path('build/phase8/PERFORMANCE_10000.pickle').write_bytes(pickle.dumps((SimpleNamespace(events=events),None,None,str(store.root))))
    write('larger_fixture_manifest.json',dict(events=len(events),source_sha256=sources,derivation='Twice the exact original_fields of each source in the 5,000-event fixture, in cached normalized event order; new raw offsets and performance sensor scope. No truth generated.',quality_claims=False,PROVIDER_CALLS=0))
if __name__=='__main__':main()
