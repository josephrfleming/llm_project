"""Compare every frozen semantic field; no projection is changed here."""
import json,socket
from pathlib import Path
from unittest.mock import patch
from phase9_common import *

def main():
    from evidence_first_soc.claim_validation import validate_graph,ValidationContext
    from evidence_first_soc.model_eval.indexed_validation import validate as indexed_proposal
    from evidence_first_soc.model_eval.contracts import Proposal
    manifest=json.loads((OUT/'golden_validation_manifest.json').read_bytes()); extra=json.loads((OUT/'fixture_golden_manifest.json').read_bytes()); manifest['histories']+=extra['rows']; manifest['claim_count']+=extra['claims']; rows=[]; mismatches=[]; stats=[]
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
        for row in manifest['histories']:
            obj,g,c,p,env,cg,b=load(row); diagnostics={}
            got=validate_graph(cg,g,p,b,diagnostics=diagnostics)
            if canonical(got)!=canonical(obj['graph_result']):mismatches.append(row['name']+':graph')
            with ValidationContext(p,b) as ctx:
                actual=[dict(claim=x['claim'],result=ctx.validate_claim(ClaimNode.model_validate(x['claim']))) for x in obj['claim_results']]
            if canonical(actual)!=canonical(obj['claim_results']):mismatches.append(row['name']+':claims')
            rows.append(dict(name=row['name'],claims=len(actual),graph_match=canonical(got)==canonical(obj['graph_result']),claims_match=canonical(actual)==canonical(obj['claim_results']),result_sha256=sha(canonical(actual))))
            stats.append(dict(name=row['name'],**diagnostics)); print(row['name'],'PASS' if rows[-1]['claims_match'] else 'FAIL',flush=True)
        # Stored Phase-5 graphs contain historically bound next-evidence UNKNOWN IDs.
        # Their complete artifact/validation was frozen in historical_freeze before
        # optimization; each CLAIM node uses its already-frozen per-claim result.
        frozen=json.loads((OUT/'historical_freeze.json').read_bytes())['files']
        for row in [r for r in manifest['histories'] if r['name'].startswith('phase5_')]:
            path=Path('experiments/phase5/contextual_selection_v1')/('evaluation_capability_'+row['name'][7:]+'.json')
            assert sha(path.read_bytes())==frozen[str(path)]
            stored=json.loads(path.read_bytes());obj,g,c,p,env,cg,b=load(row)
            from evidence_first_soc.investigation.models import Envelope,ClaimGraph
            cg=ClaimGraph.model_validate(stored['claims']);env=Envelope.model_validate(stored['envelope']);b=EvidenceBroker(g,c,env,b.store)
            expected={x['claim']['node_id']:x for x in obj['claim_results']}
            for n in cg.nodes:
                if n.node_type=='CLAIM':assert canonical(n)==canonical(expected[n.node_id]['claim'])
            got=validate_graph(cg,g,p,b)
            with ValidationContext(p,b) as ctx:
                actual=[dict(claim=n.model_dump(mode='json'),result=ctx.validate_claim(n)) for n in cg.nodes if n.node_type=='CLAIM']
            claim_match=all(canonical(x['result'])==canonical(expected[x['claim']['node_id']]['result']) for x in actual)
            graph_match=canonical(got)==canonical(stored['validation'])
            if not claim_match or not graph_match:mismatches.append(str(path))
            rows.append(dict(name='stored_'+row['name'],claims=len(actual),graph_match=graph_match,claims_match=claim_match,result_sha256=sha(canonical(actual)),preoptimization_artifact=str(path),preoptimization_artifact_sha256=frozen[str(path)]))
            manifest['claim_count']+=len(actual)
        controls=json.loads((OUT/'phase6_controls.json').read_bytes()); mutation_rows=[]
        for group in controls['groups']:
            obj,g,c,p,env,cg,b=load(group['input']); base=ClaimNode.model_validate(group['base'])
            with ValidationContext(p,b) as ctx:
                for expected in group['results']:
                    claim=base.model_copy(update=variants(base)[expected['test']]); got=ctx.validate_claim(claim)
                    match=canonical(got)==canonical(expected['verdict']); mutation_rows.append(dict(history=group['history_id'],case=group['case_id'],test=expected['test'],match=match,result=got))
                    if not match:mismatches.append('phase6:'+group['case_id']+expected['test'])
        phase4=json.loads((OUT/'phase4_golden_manifest.json').read_bytes()); p4=[]
        for row in phase4['rows']:
            obj=read(row); got=indexed_proposal(Proposal.model_validate(obj['proposal']),Packet.model_validate(obj['packet'])); match=canonical(got)==canonical(obj['result'])
            p4.append(dict(file=row['file'],match=match,claims=row['claims']))
            if not match:mismatches.append(row['file'])
    write('semantic_equivalence_results.json',dict(VALIDATION_SEMANTIC_MISMATCH_COUNT=len(mismatches),mismatches=mismatches,golden_claims=manifest['claim_count'],golden_graphs=len(rows),histories=rows,phase6_controls=mutation_rows,phase4=p4,phase4_claims=sum(r['claims'] for r in p4),projection_sha256=manifest['projection_sha256'],PROVIDER_CALLS=0))
    write('cache_index_statistics.json',dict(batches=stats,raw_cache_enabled=False,raw_cache_reason='Store has immutable-write discipline but files remain externally mutable; every retrieval retains original SHA256 and normalized replay verification.',provenance_cache_enabled=False,provenance_shape='Flat RawReference records; no recursive provenance or claim dependency support exists in legacy policy.'))
    assert not mismatches,mismatches
if __name__=='__main__':main()
