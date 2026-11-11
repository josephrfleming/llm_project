"""Same Phase-8 full-pipeline profile, INDEXED_V1 routing and validation."""
import json,socket
from unittest.mock import patch
from phase9_common import *

def main():
    import phase9_pipeline_worker as old
    import phase8_baseline as base
    captured={}
    def capture(name,data):captured.update(data)
    # Only artifact destination and validator selection differ from the Phase-8 harness.
    with patch.object(old,'write',capture),patch.object(old,'OUT',base.OUT):old.main('optimized')
    before=json.loads((base.OUT/'optimized_pipeline.json').read_bytes())
    for item in [before,captured]:
        t=item['stages_seconds']
        item['total_pipeline_seconds']=sum(t[k] for k in ['ingest','normalize','route','graph','anchor_binding','group','hypotheses','full_investigation','analyst_rendering'])
        item['packet_replay_and_unattributed_seconds']=t['full_investigation']-sum(t[k] for k in ['context_envelope','broker','next_evidence','claim_evidence_graph','claim_validation'])
    write('full_pipeline_profile.json',dict(phase8=before,phase9=captured,downstream_exact=before['downstream_hashes']==captured['downstream_hashes'],note='Same Phase-8 harness and canonical downstream hashes. Full investigation excludes initial ingestion/routing/graph/group/hypotheses and rendering. Its residual contains packet construction with full graph replay. Unrelated stage variance is not attributed to validation.',PROVIDER_CALLS=0))
if __name__=='__main__':main()
