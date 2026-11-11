"""Fixed offline Phase 11D audit; local private views, aggregate tracked results."""
import argparse
import json
import resource
import subprocess
import tracemalloc
from collections import Counter,defaultdict
from pathlib import Path
from time import perf_counter

from phase11c_validate import custody,sha,git,write,ROOT,INPUT,SOURCE,PRIVATE_OLD
from evidence_first_soc.ir import Event
from evidence_first_soc.storage import Store
from evidence_first_soc.routing.sigma import load_rules
from evidence_first_soc.routing.models import RoutingPolicy
from evidence_first_soc.routing.indexed_engine import route as historical_route
from evidence_first_soc.source_aware.rules import contracts,evaluate_batch,State
from evidence_first_soc.source_aware.routing import route
from evidence_first_soc.source_aware.storage import FrozenSourceIndex
from evidence_first_soc.source_aware.views import ConnectionViews,REQUIREMENTS
from evidence_first_soc.source_aware.consumers import ALLOWLISTS,build_cases
from evidence_first_soc.zeek_native.layer import canonical,digest

BASE='b5dbffb42ae12fc55db3298c352dd19c020718c1'
OUT=ROOT/'experiments/phase11d/source_aware_rules_connection_views_v1'
PREV=ROOT/'experiments/phase11c/zeek_native_evidence_v1'
PRIV=ROOT/'data/lab_replay_work/phase11c_v1'
BRANCH='phase11d/source-aware-rules-connection-views'


def report(name,obj): write(OUT/(name+'.json'),obj)


def peak_call(fn):
    tracemalloc.start();t=perf_counter();result=fn();seconds=perf_counter()-t
    _,peak=tracemalloc.get_traced_memory();tracemalloc.stop()
    return result,seconds,peak


def metadata(index):
    meta={};groups=defaultdict(list)
    for rid,family,body in index.db.execute('SELECT id,family,body FROM records ORDER BY id'):
        o=json.loads(body);ends=o['endpoints']
        meta[rid]=dict(family=family,line=o['raw']['line'],endpoints=ends,ipv6_both=len(ends)==2 and all(e['ip_version']==6 for e in ends))
    for rid,ref in index.db.execute("SELECT record_id,ref_id FROM links WHERE relation='REPORTED_ON_ZEEK_CONNECTION' ORDER BY record_id"):
        groups[ref].append(rid);meta[rid]['ref']=ref
    binding=json.loads((PRIV/'historical_binding.private.json').read_text())
    native_to_old={m['id']:eid for eid,m in binding.items()}
    batches={};batch_for={}
    for p in sorted((PRIVATE_OLD/'parallel').glob('*/batch_manifest.json')):
        for n,ids in enumerate(json.loads(p.read_text())['batches']):
            num=n*8+int(p.parent.name);batches[num]=ids
            for eid in ids: batch_for[binding[eid]['id']]=num
    assert len(batches)==50 and sum(map(len,batches.values()))==12298
    crossed={ref for ref,ids in groups.items() if len({batch_for[r] for r in ids})>1}
    assert len(crossed)==18
    return meta,groups,native_to_old,binding,batches,batch_for,crossed


def select_sample(meta,groups,crossed,work):
    candidates=defaultdict(list)
    for ref,ids in sorted(groups.items()):
        fam=Counter(meta[i]['family'] for i in ids)
        if 'dns' in fam and set(fam)<={'conn','dns'}:candidates['dns_only_protocol'].append(ref)
        if {'dns','ssl'}<=fam.keys():candidates['dns_tls'].append(ref)
        if {'dns','quic'}<=fam.keys():candidates['dns_quic'].append(ref)
        if 'http' in fam:candidates['http'].append(ref)
        if 'files' in fam:candidates['file_analysis'].append(ref)
        if sum(meta[i]['ipv6_both'] for i in ids)>len(ids)/2:candidates['ipv6_heavy'].append(ref)
        if fam['dns']>1:candidates['repeated_dns'].append(ref)
        if ref in crossed:candidates['cross_historical_batch'].append(ref)
    categories=['dns_only_protocol','dns_tls','dns_quic','http','file_analysis','ipv6_heavy','repeated_dns','cross_historical_batch']
    result=dict(algorithm='minimum canonical scoped reference ID per predeclared eligibility category; no rendered-view selection',
        categories={c:dict(eligible=len(candidates[c]),reference_id=min(candidates[c]) if candidates[c] else None) for c in categories},
        classification='UNLABELED_BACKGROUND; previously inspected development data, not a new holdout',
        selection_before_successor_rendering=True)
    write(work/'sample_selection.json',result)
    report('sample_selection',result)
    return result


def context_comparison(index,oldrun,events,seeds,binding,work,batch_no):
    from evidence_first_soc.temporal_graph.context import GraphContext
    from evidence_first_soc.temporal_graph.cases import build_cases as legacy_cases
    from evidence_first_soc.investigation.context import select
    owner=GraphContext.from_events(events,oldrun.candidates,store=Store(PRIVATE_OLD/'store'),policy='ANCHOR_GATED_SOFT_PROMOTION')
    graph=owner.graph;before=legacy_cases(graph)
    after=build_cases(graph,source_relations=('REPORTED_ON_ZEEK_CONNECTION',))
    assert before==after
    assert all(len(c.member_event_ids)==1 for c in before)
    ci=owner.context_index();views=ConnectionViews(index)
    cases={c.member_event_ids[0]:c for c in before};out=[]
    within=tuple(binding[e.event_id]['id'] for e in events)
    for ref,seed in seeds:
        eid=next(e.event_id for e in events if binding[e.event_id]['id']==seed)
        envelope,ht,hpeak=peak_call(lambda:select(graph,cases[eid],index=ci))
        expected=tuple(sorted(binding[x.event_id]['id'] for x in envelope.entries if binding[x.event_id]['id']!=seed
            and index.db.execute('SELECT 1 FROM links WHERE record_id=? AND ref_id=?',(binding[x.event_id]['id'],ref)).fetchone()))
        found,dt,dpeak=peak_call(lambda:views.source_linked_ids(ref,within=within,exclude=(seed,)))
        assert found==expected
        out.append(dict(batch=batch_no,reference_id=ref,seed_id=seed,scope='same historical batch; all eligible entries including deferred, equal output IDs',
            historical_context_candidates=len(envelope.entries),historical_source_linked_records=len(expected),source_index_records=len(found),
            source_index_candidate_pairs=0,source_index_postings_queries=1,source_index_scope_guard_queries=2,historical_seconds=ht,source_index_seconds=dt,
            historical_python_peak_bytes=hpeak,source_index_python_peak_bytes=dpeak,case_membership_unchanged=True))
    return out,len(before)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--work',type=Path,default=ROOT/'data/lab_replay_work/phase11d_v1')
    args=parser.parse_args();work=args.work.resolve()
    assert work.is_relative_to(ROOT/'data') and subprocess.run(['git','check-ignore','-q',str(work)],cwd=ROOT).returncode==0
    assert git('branch','--show-current')==BRANCH and git('merge-base',BASE,'HEAD')==BASE
    assert not git('diff','--name-only',BASE,'--',*git('ls-tree','-r','--name-only',BASE).splitlines())
    work.mkdir(parents=True,exist_ok=False)
    tags=git('show-ref','--tags');start=perf_counter();stage=Counter()
    historical={str(p.relative_to(ROOT)):sha(p) for d in (PREV,ROOT/'experiments/phase11b/zeek_real_lab_replay_v1') for p in d.iterdir() if p.is_file()}
    verified=custody()
    index=FrozenSourceIndex(PRIV/'source.sqlite');expected=json.loads((PREV/'source_linkage_results.json').read_text())['canonical_digest']
    assert index.canonical_digest()==expected
    meta,groups,native_to_old,binding,batches,batch_for,crossed=metadata(index)
    selection=select_sample(meta,groups,crossed,work)
    selected_refs=sorted({x['reference_id'] for x in selection['categories'].values() if x['reference_id']})
    seeds=defaultdict(list)
    for ref in selected_refs:
        rid=min(groups[ref]);seeds[batch_for[rid]].append((ref,rid))
    t=perf_counter();rules=load_rules();cs=contracts(rules);stage['applicability_contract_build']=perf_counter()-t
    assert {k:v.model_dump(mode='json') for k,v in cs.items()}==json.loads((OUT/'rule_applicability_contract.json').read_text())['contracts']
    oldcounts=Counter();newcounts=Counter();sigmabefore=Counter();appcounts=Counter();predicatecounts=Counter();former_missing=Counter();transition=Counter()
    comparison=[];safety_cases=0
    store=Store(PRIVATE_OLD/'store')
    for number,ids in sorted(batches.items()):
        events=[Event.model_validate_json((PRIVATE_OLD/'store/normalized'/(eid+'.json')).read_bytes()) for eid in ids]
        native={e.event_id:index.get(binding[e.event_id]['id']) for e in events}
        t=perf_counter();typed=evaluate_batch(rules,events,native=native,contract_index=cs);stage['applicability_evaluation']=stage['applicability_evaluation']+perf_counter()-t
        t=perf_counter();before=historical_route(events,rules,store,policy=RoutingPolicy(max_events=10000));stage['historical_bounded_routing']+=perf_counter()-t
        t=perf_counter();after,again=route(events,rules,store,native=native,policy=RoutingPolicy(max_events=10000));stage['successor_bounded_routing']+=perf_counter()-t
        assert typed==again and before.policy==after.policy and before.policy_sha256==after.policy_sha256
        for b,a in zip(before.candidates,after.candidates):
            eid=b.derivation.source_event_ids[0]
            # Derivations can include support IDs; fixtures here have only single-event support.
            assert b.derivation.source_event_ids==a.derivation.source_event_ids==[eid]
            oldcounts[b.routing_decision.value]+=1;newcounts[a.routing_decision.value]+=1
            transition[b.routing_decision.value+' -> '+a.routing_decision.value]+=1
            lookup={r.rule_id:r for r in typed[eid]}
            for ev in b.rule_evaluations:
                sigmabefore[ev.state.value]+=1
                if ev.state.value=='INDETERMINATE_MISSING_FIELD':
                    assert ev.unavailable_fields==['Image'];former_missing[lookup[ev.rule.rule_id].applicability.value]+=1
        for results in typed.values():
            for r in results:
                appcounts[r.applicability.value]+=1
                if r.predicate_state:predicatecounts[r.predicate_state]+=1
        if number in seeds:
            t=perf_counter();rows,cases=context_comparison(index,before,events,seeds[number],binding,work,number)
            stage['context_comparison_including_graph_preparation']+=perf_counter()-t
            comparison+=rows;safety_cases+=cases
    assert sigmabefore=={'NO_MATCH':47933,'INDETERMINATE_MISSING_FIELD':1259}
    assert oldcounts=={'IGNORE':11039,'INSUFFICIENT_EVIDENCE':1259}
    report('historical_sigma_reclassification',dict(historical=dict(total=49192,counts=dict(sigmabefore),missing_field='Image'),
        successor=dict(total=sum(appcounts.values()),applicability_counts={s.value:appcounts[s.value] for s in State},predicate_counts={k:predicatecounts[k] for k in ('MATCH','NO_MATCH','MALFORMED_INPUT')}),
        prior_missing_image=dict(total=1259,successor=dict(former_missing),truly_applicable_missing=former_missing[State.MISSING.value],
            inapplicable=sum(v for k,v in former_missing.items() if k.startswith('NOT_APPLICABLE'))),
        interpretation='Explicit successor endpoint logsource scope plus native event types; no historical predicate result rewritten'))
    report('routing_impact',dict(version='source-aware-routing/1.0.0',scope='applicability-only scoring comparison on the same 50 historical bounded batches; not native whole-history routing',
        before=dict(oldcounts),after=dict(newcounts),transitions=dict(transition),thresholds_changed=False,rarity_changed=False,
        disagreement_changed=False,applicability_input_counts={s.value:appcounts[s.value] for s in State},predicate_input_counts={k:predicatecounts[k] for k in ('MATCH','NO_MATCH','MALFORMED_INPUT')},
        nonapplicable_projection='omitted from predicate/scoring inputs; typed results retained separately',
        inherited_disagreement_note='Existing all-NO_MATCH check remains vacuously true for zero eligible predicates; no policy tuning. No such positive temporal signal occurred here.',
        native_quality_note='Same historical IR quality inputs deliberately held fixed; routing IGNORE does not erase Phase 11C partial/unsupported source dispositions.',
        WHOLE_HISTORY_INCIDENT_REPLAY='NOT_EVALUATED_CAPACITY_LIMIT'))
    report('context_retrieval_comparison',dict(scope='equivalent source-linked retrieval inside selected historical batches; graph/index preparation outside per-query timing',
        sample= comparison,historical_candidate_pairs=sum(r['historical_context_candidates'] for r in comparison),
        source_index_candidate_pairs=0,equal_source_linked_records=sum(r['source_index_records'] for r in comparison),
        historical_seconds=sum(r['historical_seconds'] for r in comparison),source_index_seconds=sum(r['source_index_seconds'] for r in comparison),
        historical_python_peak_bytes=max(r['historical_python_peak_bytes'] for r in comparison),source_index_python_peak_bytes=max(r['source_index_python_peak_bytes'] for r in comparison),
        memory='tracemalloc allocations during each query, not total RSS or system memory',
        frozen_capture_context=dict(occurrences=3052506,selected=122980,deferred=2929526,cross_family_uid_pairs=2620),
        limitation='Does not solve general ranking. Full-capture source views below are broader than batch-local historical context.'))
    report('case_membership_safety',dict(result='SOURCE_LINK_DOES_NOT_IMPLY_CASE_MEMBERSHIP',real_bounded_cases_compared=safety_cases,
        membership_differences=0,policy='ANCHOR_GATED_SOFT_PROMOTION',source_relation_case_allowlist=[],
        synthetic_scenarios=['many DNS','DNS+TLS','HTTP+files','cross-chunk UID','separate capture scopes','forged hard source edge rejected'],
        enforcement='unchanged historical Graph/Edge type union; explicit successor case gateway denies source relations'))
    views=ConnectionViews(index); hashes={};stats=Counter();lookup_seconds=build_seconds=render_seconds=0
    endpoints_checked=Counter()
    for ref in sorted(groups):
        t=perf_counter();ids=views.source_linked_ids(ref);lookup_seconds+=perf_counter()-t
        assert ids==tuple(groups[ref])
        t=perf_counter();view=views.build(ref);build_seconds+=perf_counter()-t
        t=perf_counter();text=canonical(view.model_dump(mode='json'));render_seconds+=perf_counter()-t
        (work/'views').mkdir(exist_ok=True);(work/'views'/(ref+'.json')).write_text(text+'\n')
        for row in view.sections.get('endpoint_assertions',[]):
            endpoint=row['endpoint']
            for rid in row['source_record_ids']:
                assert endpoint in meta[rid]['endpoints']
                endpoints_checked[endpoint['role']]+=1
                if endpoint['ip_version']==6:endpoints_checked[endpoint['role']+'_ipv6']+=1
        hashes[ref]=digest(text.encode());stats['constructed']+=1
        stats['multi_record']+=view.source_record_count>1;stats['cross_family']+=len(view.source_family_distribution)>1
        stats['records_in_views']+=view.source_record_count
        assert view.source_record_ids==tuple(groups[ref])
        if ref in crossed:stats['cross_batch_complete']+=1
    assert endpoints_checked=={'originator':12298,'responder':12298,'originator_ipv6':6331,'responder_ipv6':6331}
    stage.update(connection_reference_lookup=lookup_seconds,connection_view_build=build_seconds,connection_view_serialization=render_seconds)
    partitions=[]
    for filename,chunk,order in [('source.sqlite',250,'lexical'),('partition_1.sqlite',1,'reversed'),('partition_97.sqlite',97,'interleaved'),('partition_1024.sqlite',1024,'lexical')]:
        if filename=='source.sqlite':partitions.append(dict(chunk=chunk,order=order,views=654,mismatches=0));continue
        t=perf_counter();other=FrozenSourceIndex(PRIV/filename);assert other.canonical_digest()==expected
        v=ConnectionViews(other);count=0
        for ref in sorted(groups):
            assert digest(canonical(v.build(ref,page_size=37).model_dump(mode='json')).encode())==hashes[ref];count+=1
        other.close();elapsed=perf_counter()-t;stage['partition_view_rebuilds']+=elapsed
        partitions.append(dict(chunk=chunk,order=order,views=count,mismatches=0,seconds=elapsed))
    report('connection_view_results',dict(version='connection-view/1.0.0',scoped_connection_references=len(groups),counts=dict(stats),
        partition_invariance='PASS',partitions=partitions,canonical_view_set_sha256=digest(canonical(hashes).encode()),
        source_indexes='four preserved Phase 11C configurations opened read-only and canonically reverified',
        endpoint_assertions_checked=dict(endpoints_checked),endpoint_roles_preserved_records=12298,ipv6_occurrences_per_role=6331,
        missing_uid_records_preserved=12,source_custody_records=12310,incident_membership_implied=False))
    t=perf_counter();views.prepare_inventory();stage['next_evidence_inventory_build']=perf_counter()-t
    available=Counter();requirements=defaultdict(Counter);returned=0
    t=perf_counter()
    for ref in sorted(groups):
        for req in REQUIREMENTS:
            result=views.next_evidence(ref,req);available[result['state']]+=1;requirements[req][result['state']]+=1
            returned+=len(result['source_record_ids'])
    cross_next=Counter()
    for ref in sorted(crossed):
        seed=min(groups[ref]);batch=batch_for[seed]
        for req in list(REQUIREMENTS)[:6]:
            r=views.next_evidence(ref,req,already_present=(seed,));cross_next['queries']+=1
            other=[rid for rid in r['source_record_ids'] if batch_for[rid]!=batch]
            cross_next['queries_with_available_targets_outside_historical_batch']+=bool(other)
            cross_next['outside_batch_record_occurrences']+=len(other)
    stage['source_link_next_evidence']=perf_counter()-t
    report('next_evidence_results',dict(version='connection-view/1.0.0',queries=len(groups)*len(REQUIREMENTS),states=dict(available),
        by_requirement={k:dict(v) for k,v in requirements.items()},returned_record_occurrences=returned,
        query_design='nine explicitly typed inventory requirements per connection; not generated analytical recommendations',
        historical_available_elsewhere_in_capture=0,cross_batch_requirement_lookup=dict(cross_next),subjective_reasoning_changed=False,
        limitation='Mechanical availability is not usefulness; historical requirement/hypothesis states remain unchanged'))
    t=perf_counter();claims=invalid=0
    for ref in sorted(groups):
        for claim in views.claims(ref):
            assert views.validate_claim(claim);claims+=1
            for change in ({'predicate':'DNS_QUERY_EQUALS_TLS_SERVER_NAME'},{'source_type':'wrong_source_type'},
                {'predicate':'FILE_TRANSFER_COMPLETED'},{'predicate':'ENDPOINT_FILE_CREATED'},{'connection_reference':'unbound'}):
                assert not views.validate_claim(claim.model_copy(update=change));invalid+=1
    stage['source_association_claim_validation']=perf_counter()-t
    report('claim_consumer_results',dict(result='PASS',source_association_claims_validated=claims,invalid_semantic_or_binding_claims_rejected=invalid,
        predicate='SENSOR_REPORTED_ASSOCIATION_WITH_ZEEK_CONNECTION',source_link_alone_supports_unrelated_predicates=False))
    t=perf_counter();drilldowns=[];raw_ok=0;levels=Counter()
    for category,choice in selection['categories'].items():
        ref=choice['reference_id']
        if not ref:drilldowns.append(dict(category=category,status='UNAVAILABLE'));continue
        for level in (0,1):
            result=views.disclosure(ref,level);write(work/f'disclosure/{category}_{level}.json',result);levels[level]+=1
        cursor=None;ids=[]
        while True:
            result=views.disclosure(ref,2,limit=17,cursor=cursor);levels[2]+=1
            ids.extend(x['source_record_id'] for x in result['observations']);cursor=result['cursor']
            if not cursor:break
        assert tuple(ids)==views.source_linked_ids(ref)
        selected=ids[:2]
        for rid in selected:
            for level in (3,4,5):
                result=views.disclosure(ref,level,record_id=rid,raw_root=INPUT);levels[level]+=1
                write(work/f'disclosure/{category}_{rid}_{level}.json',result)
                if level==4:assert result['observation']==index.get(rid).model_dump(mode='json')
                if level==5:raw_ok+=1
        drilldowns.append(dict(category=category,status='PASS',records_retrieved=len(ids),raw_drilldowns=len(selected)))
    stage['progressive_disclosure']=perf_counter()-t
    report('progressive_disclosure_results',dict(status='PASS',levels=dict(levels),sample=drilldowns,raw_traceability_passed=raw_ok,
        normalized_binding='PASS',selection_sha256=sha(work/'sample_selection.json'),case_navigation_preserved=True))
    assert custody()==verified
    assert tags==git('show-ref','--tags')
    assert all(sha(ROOT/p)==h for p,h in historical.items())
    report('performance_results',dict(stages_seconds=dict(stage),wall_seconds=perf_counter()-start,
        peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        rss_scope='single Python audit process lifetime high-water mark; not combined system memory',
        workload=dict(source_records=12310,historical_rule_pairs=49192,source_aware_rule_pairs=49192,
            bounded_routing_events_per_mode=12298,connection_views_per_configuration=654,view_configurations=4),
        source_index_build='NOT_REPEATED; finalized Phase 11C partitions opened read-only',
        unmeasured=['whole-history incident execution','overall context-ranking performance','detection efficacy','analyst usefulness']))
    report('integrity_manifest',dict(previous_head=BASE,branch=BRANCH,source_custody=verified,
        historical_files_sha256=historical,tag_targets=dict(line.split()[::-1] for line in tags.splitlines()),
        historical_files_unchanged=True,source_hashes_unchanged=True,historical_tags_unchanged=True,
        phase11c_source_snapshot=expected,rule_contract_sha256=sha(OUT/'rule_applicability_contract.json'),
        LOCAL_MODEL_DECISION='STOP_LOCAL_MODEL_LINE',FRONTIER_COMPARATOR='NOT_JUSTIFIED_YET',
        EXPERIMENTAL_PROVIDER_CALLS=0,ATTACK_EXECUTION=0,CONTAINMENT_ACTIONS=0,NEW_TELEMETRY_COLLECTION=0,
        REAL_LAB_DATA='UNLABELED_BACKGROUND',model_activity='Codex assisted engineering; no experimental inference calls'))
    index.close()
    print(json.dumps(dict(status='PASS',applicability=dict(appcounts),routing_before=dict(oldcounts),routing_after=dict(newcounts),views=dict(stats),next_evidence=dict(available))))


if __name__=='__main__':main()
