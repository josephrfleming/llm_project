"""Freeze all available Phase-4 JSONL validator fixtures, independent of provider execution."""
import json,socket
from pathlib import Path
from datetime import datetime,timezone
from unittest.mock import patch
from phase9_baseline import *
from evidence_first_soc.ingest import ingest_file
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.temporal_graph.builder import build

def main():
    rows=[]
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
        for path in sorted(Path('tests/fixtures/phase4').glob('*.jsonl')):
            store=Store(Path('build/phase9/all_fixtures')/path.stem)
            with patch('evidence_first_soc.ingest.now',return_value=datetime(2026,9,7,tzinfo=timezone.utc)):
                refs=ingest_file(path,'sysmon','lab',store)
            g=build([normalize(r,store.read_raw(r.raw_record_id)) for r in refs],store=store)
            for k,c in enumerate(build_cases(g)):
                rows.append(evaluate('fixture_'+path.stem+'_'+str(k),g,c,derive(g,c),store))
    Store.immutable_write(OUT/'fixture_golden_manifest.json',canonical(dict(rows=rows,claims=sum(r['claims'] for r in rows),fixtures=60)))
if __name__=='__main__':main()
