"""Canonical, local-only Phase-9 evaluation IO."""
import gzip,json
from pathlib import Path
from phase9_baseline import OUT,sha,write
from evidence_first_soc.temporal_graph.models import Graph,Case
from evidence_first_soc.model_eval.packet import Packet,canonical
from evidence_first_soc.investigation.models import Envelope,ClaimGraph,ClaimNode
from evidence_first_soc.investigation.broker import EvidenceBroker
from evidence_first_soc.storage import Store

def read(row):
    path=OUT/row['file']; data=path.read_bytes(); assert sha(data)==row['sha256']; raw=gzip.decompress(data); assert sha(raw)==row['semantic_sha256']; return json.loads(raw)
def load(row):
    obj=read(row); g=Graph.model_validate(obj['graph']); c=Case.model_validate(obj['case']); p=Packet.model_validate(obj['packet']); env=Envelope.model_validate(obj['envelope']); cg=ClaimGraph.model_validate(obj['claim_graph'])
    return obj,g,c,p,env,cg,EvidenceBroker(g,c,env,Store(obj['store']))
def selected(scale):
    m=json.loads((OUT/'golden_validation_manifest.json').read_bytes())
    rows=[r for r in m['histories'] if r['events']==scale and r['name'].startswith('HISTORY_')]
    return max(rows,key=lambda r:r['claims'])
def variants(base):
    return {'valid_control':{},'nonexistent_evidence':{'evidence_ids':('event_'+'0'*64,)},'wrong_namespace':{'evidence_ids':(base.provenance[0].raw_record_id,)},'outside_snapshot':{'evidence_ids':('event_'+'f'*64,)},'hard_assertion_from_soft':{'predicate':'PROCESS_OPENED_CONNECTION'},'completion_from_request':{'predicate':'RETRIEVAL_COMPLETED'},'false_clock_ordering':{'predicate':'AUTHENTICATION_PRECEDED_PROCESS'},'identity_promotion':{'predicate':'SAME_PRINCIPAL'}}
