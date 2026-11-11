"""Offline replay of available provider responses; never imports a transport."""
import json
from pathlib import Path
from phase9_baseline import OUT,save,write,sha
from evidence_first_soc.model_eval.packet import Packet,digest
from evidence_first_soc.model_eval.contracts import Proposal
from evidence_first_soc.model_eval.validation import validate

def main():
    rows=[]; excluded=[]
    for record in sorted(Path('experiments/phase4b').glob('*/attempts/*/record.json')):
        r=json.loads(record.read_bytes()); path=Path(r.get('runtime_path','missing'))/'normalized_response.json'
        pp=Path('experiments/phase4b/authorization_preflight_v1/cases')/r.get('case_key','missing')/'packet.json'
        if not path.exists() or not pp.exists():
            excluded.append(dict(record=str(record),reason='response or packet unavailable')); continue
        p=Packet.model_validate_json(pp.read_bytes())
        try: proposal=Proposal.model_validate_json(path.read_bytes())
        except ValueError:
            excluded.append(dict(record=str(record),reason='schema-invalid response; retained in historical schema validation')); continue
        try: result=validate(proposal,p)
        except ValueError:
            excluded.append(dict(record=str(record),reason='historical identity/packet mismatch')); continue
        artifact=save('phase4_'+str(len(rows)),dict(packet=p.model_dump(mode='json'),proposal=proposal.model_dump(mode='json'),result=result))
        rows.append(dict(record=str(record),response_sha256=sha(path.read_bytes()),packet_sha256=digest(p),claims=len(proposal.proposed_claims),**artifact))
    write('phase4_golden_manifest.json',dict(rows=rows,excluded=excluded,claims=sum(r['claims'] for r in rows),PROVIDER_CALLS=0))
    print(len(rows),'Phase-4 responses',sum(r['claims'] for r in rows),'claims',len(excluded),'exclusions')
if __name__=='__main__': main()
