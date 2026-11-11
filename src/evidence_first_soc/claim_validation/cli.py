"""Local diagnostics for universal claim validation; no persisted truth cache."""
import json
from time import perf_counter
from .graph import validate_graph, ValidationContext
from .context import IMPLEMENTATION, VALIDATOR_VERSION
from evidence_first_soc.investigation.broker import EvidenceBroker
from evidence_first_soc.investigation.context import select
from evidence_first_soc.investigation.reasoning import materialize, next_evidence
from evidence_first_soc.model_eval.packet import canonical


def add_commands(commands):
    subs=commands.add_parser('validate',help='Profile, compare and explain claim validation').add_subparsers(dest='validate_command',required=True)
    for name in ('profile','compare'):
        p=subs.add_parser(name);p.add_argument('reference',help='Case ID or archived/current snapshot ID')
        if name=='compare':
            p.add_argument('--legacy',action='store_true');p.add_argument('--optimized',action='store_true')
    p=subs.add_parser('explain');p.add_argument('claim_id');p.add_argument('--case-id');p.add_argument('--snapshot-id')
    p=subs.add_parser('cache');c=p.add_subparsers(dest='cache_command',required=True);p=c.add_parser('stats');p.add_argument('--reference')


def _cases(store, reference=None, claim_id=None, case_id=None, snapshot_id=None):
    from evidence_first_soc.history.navigation import Archive
    from evidence_first_soc.temporal_graph.models import Case,Hypothesis
    from evidence_first_soc.investigation.models import Envelope,ClaimGraph
    from evidence_first_soc.correlation.packet import packet
    # Historical graph/chain/raw replay remains authoritative. Diagnostic reruns
    # do not overwrite archived validation or add new timings to old artifacts.
    archive=Archive(store)
    for snapshot in archive.snapshots():
        if snapshot_id and snapshot['snapshot_id']!=snapshot_id:continue
        for row in snapshot['cases']:
            if case_id and row['case']['case_id']!=case_id:continue
            if reference and reference not in (snapshot['snapshot_id'],row['case']['case_id']):continue
            if claim_id and not any(n['node_id']==claim_id for n in row['claims']['nodes']):continue
            g=archive.graph(snapshot['snapshot_id']);c=Case.model_validate(row['case']);hs=tuple(Hypothesis.model_validate(h) for h in row['hypotheses']);env=Envelope.model_validate(row['envelope']);cg=ClaimGraph.model_validate(row['claims']);p=packet(g,c,hs,store)
            yield g,c,p,env,cg,dict(historical=True,sequence=snapshot['sequence'],historical_validator='LEGACY_PHASE5',recorded_validation=row['validation'])
    if snapshot_id and not (store.root/'graphs/current.json').exists():return
    if not (store.root/'graphs/current.json').exists():return
    from evidence_first_soc.temporal_graph.artifacts import load,verify
    from evidence_first_soc.temporal_graph.cases import replay
    g,j=load(store);verify(store,g,j);cases,all_hs=replay(j)
    if snapshot_id and g.snapshot.snapshot_id!=snapshot_id:return
    for c in cases.values():
        if case_id and c.case_id!=case_id:continue
        if reference and reference not in (g.snapshot.snapshot_id,c.case_id):continue
        hs=tuple(sorted((h for h in all_hs.values() if h.case_id==c.case_id and h.case_revision==c.case_revision),key=lambda h:h.hypothesis_id))
        env=select(g,c,hs);b=EvidenceBroker(g,c,env,store);cg=materialize(g,c,hs,env,next_evidence(g,c,hs,env,b))
        if claim_id and not any(n.node_id==claim_id for n in cg.nodes):continue
        yield g,c,packet(g,c,hs,store),env,cg,dict(historical=False)


def dispatch(args,store):
    if args.validate_command=='cache' and not args.reference:
        print(json.dumps(dict(implementation=IMPLEMENTATION,validator_version=VALIDATOR_VERSION,persistent_cache=False,active_contexts=0,raw_verification_cache=False,scope='Contexts exist only during one synchronous validation batch. Use --reference to build and inspect a specific batch.')))
        return 0
    rows=[]
    for g,c,p,env,cg,history in _cases(store,getattr(args,'reference',None),getattr(args,'claim_id',None),getattr(args,'case_id',None),getattr(args,'snapshot_id',None)):
        b=EvidenceBroker(g,c,env,store);diagnostics={};t=perf_counter();result=validate_graph(cg,g,p,b,diagnostics=diagnostics);elapsed=perf_counter()-t
        row=dict(case_id=c.case_id,snapshot_id=g.snapshot.snapshot_id,case_revision=c.case_revision,implementation=IMPLEMENTATION,seconds=elapsed,result=result,diagnostics=diagnostics,**history)
        if args.validate_command=='compare':
            from evidence_first_soc.investigation.validation import validate_graph as legacy
            t=perf_counter();old=legacy(cg,g,p,b);row.update(legacy_seconds=perf_counter()-t,legacy_result=old,VALIDATION_SEMANTIC_MISMATCH_COUNT=int(canonical(old)!=canonical(result)))
            # Graph summaries do not contain individual reasons: compare those too.
            from evidence_first_soc.investigation.validation import validate_claim as old_claim
            with ValidationContext(p,b) as ctx:
                comparisons=[dict(claim_id=n.node_id,legacy=old_claim(n,p,b),optimized=ctx.validate_claim(n)) for n in cg.nodes if n.node_type=='CLAIM']
            row['claims']=comparisons
            row['VALIDATION_SEMANTIC_MISMATCH_COUNT']+=sum(canonical(x['legacy'])!=canonical(x['optimized']) for x in comparisons)
        elif args.validate_command=='explain':
            claim=next(n for n in cg.nodes if n.node_id==args.claim_id)
            if claim.node_type!='CLAIM':raise ValueError('ID is not a CLAIM node')
            with ValidationContext(p,b) as ctx:
                verdict=ctx.validate_claim(claim)
                from evidence_first_soc.model_eval.validation import REQUIREMENTS
                row['explanation']=dict(claim_id=claim.node_id,origin=claim.origin,evidence_checked=claim.evidence_ids,provenance_checked=[r.model_dump(mode='json') for r in claim.provenance],requirements_checked=REQUIREMENTS.get(claim.predicate,()),requirements_note='Registered structure; exact existing predicate remains authoritative.',result=verdict,cache_index_use=ctx.statistics())
        rows.append(row)
    if not rows:raise ValueError('case/snapshot/claim not found')
    print(json.dumps(dict(rows=rows,PROVIDER_CALLS=0),sort_keys=True,indent=2))
    return int(any(r.get('VALIDATION_SEMANTIC_MISMATCH_COUNT',0) for r in rows))
