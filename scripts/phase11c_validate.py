"""Fixed, offline Phase 11C audit. Private derivatives stay under ignored data/.

Run with PYTHONDONTWRITEBYTECODE=1 .venv/bin/python scripts/phase11c_validate.py.
Refuses reuse of its private output directory; pass --work for an isolated rerun.
No legacy exhaustive investigation, provider transport, sensor or network actions.
"""
import argparse
import hashlib
import json
import resource
import subprocess
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path
from time import perf_counter

from evidence_first_soc.zeek_native.layer import (Scope, SourceIndex, read_records,
    trace_raw, validate_claim, digest, canonical, identity)
from evidence_first_soc.zeek_native.contract import VERSION, TYPES, TIME_MEANINGS

ROOT=Path(__file__).resolve().parents[1]
BASE='297d1c76eb67c91fd8ef1974f0d3f1570ada3fd6'
OUT=ROOT/'experiments/phase11c/zeek_native_evidence_v1'
OLD=ROOT/'experiments/phase11b/zeek_real_lab_replay_v1'
PRIVATE_OLD=ROOT/'data/lab_replay_work/phase11b_v1'
SOURCE=ROOT/'data/lab_capture/20260913T224324-0500-zeek-20min/zeek'
INPUT=ROOT/'data/lab_replay_input/zeek/20260913T224324-0500-zeek-20min'


def write(path,obj):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(obj,sort_keys=True,indent=2)+'\n')


def report(name,obj):
    write(OUT/(name+'.json'),obj)


def sha(path):
    with path.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()


def git(*args):
    return subprocess.check_output(['git',*args],cwd=ROOT,text=True).strip()


def custody():
    frozen=json.loads((OLD/'input_custody.json').read_text())
    saved={Path(p).name:h for h,p in (line.split(maxsplit=1) for line in (SOURCE/'SHA256SUMS').read_text().splitlines())}
    assert sha(SOURCE/'SHA256SUMS')==frozen['saved_manifest_sha256']
    expected={x['family']+'.log':x['sha256'] for x in frozen['files']}
    assert saved==expected
    for root in (SOURCE,INPUT):
        assert {p.name for p in root.glob('*.log')}==set(expected)
        for item in frozen['files']:
            p=root/(item['family']+'.log')
            assert not p.is_symlink() and sha(p)==item['sha256']
            with p.open('rb') as f: assert sum(1 for _ in f)==item['records']
    return dict(records=frozen['records'],files=frozen['files'],saved_manifest_sha256=frozen['saved_manifest_sha256'],
        authoritative_and_replay_hashes='PASS',permission_changes=0,classification='UNLABELED_BACKGROUND',holdout='NOT_A_NEW_HOLDOUT')


def build(path,scope,files,chunk):
    index=SourceIndex(path); batch=[]; n=0
    for file in files:
        for o in read_records(file,scope):
            batch.append(o); n+=1
            if len(batch)==chunk:
                index.add(batch); batch=[]
    if batch: index.add(batch)
    return index,n,index.finish()


def diagnose_historical(meta,work):
    """Read recorded batch layouts/case counts; verify exact eligibility premise.

    The legacy selector includes every same-sensor candidate inside 120s through
    source inventory, and ROUTED_CONTEXT_ONLY supplies a reason to every event.
    Verify those premises for all pairs without materializing ContextEntry objects.
    """
    rows=json.loads((PRIVATE_OLD/'records.json').read_text())
    old_by_id={r['event_id']:r for r in rows if r['event_id']}
    batches=[]
    for p in sorted((PRIVATE_OLD/'parallel').glob('*/batch_manifest.json')):
        d=json.loads(p.read_text()); worker=int(p.parent.name)
        for n,ids in enumerate(d['batches']): batches.append((n*8+worker,ids))
    batches.sort()
    assert [i for i,_ in batches]==list(range(50))
    ids=[i for _,batch in batches for i in batch]
    assert len(ids)==len(set(ids))==12298
    assert set(ids)=={r['event_id'] for r in rows if r['state'] in ('ACCEPTED','PARTIALLY_SUPPORTED')}
    cross=within=total=0; spans=[]; linked_pairs=0; cross_batch=defaultdict(set)
    shapes=Counter(); byold={}; sensor_scopes=set(); types=Counter(); sigma=Counter()
    from evidence_first_soc.ir import Event
    from evidence_first_soc.routing.sigma import load_rules,evaluate
    rules=load_rules()
    image_rule=next(r for r in rules if r.category=='network_connection')
    for number,batch in batches:
        shapes[len(batch)]+=1; members=[]
        for eid in batch:
            row=old_by_id[eid]; m=meta[row['family'],row['line']]
            e=Event.model_validate_json((PRIVATE_OLD/'store/normalized'/(eid+'.json')).read_bytes())
            sensor_scopes.add((e.source,e.sensor)); types[e.event_type]+=1
            ev=evaluate(image_rule,e); sigma[ev.state.value]+=1
            assert 'Image' not in e.facts
            t=Decimal(str(e.timestamp.timestamp()))
            members.append((eid,m,t)); byold[eid]=m
            if m['uid']: cross_batch[m['uid']].add(number)
        ts=[x[2] for x in members]; spans.append(float(max(ts)-min(ts)))
        # Count directed associations exactly; these are diagnostics, not new graph edges.
        for eid,a,ta in members:
            for oid,b,tb in members:
                if eid==oid: continue
                total+=1; within+=abs(ta-tb)<=120
                same=bool(a['uid'] and a['uid']==b['uid'])
                linked_pairs+=same
                cross+=same and a['family']!=b['family']
    assert len(sensor_scopes)==1
    previous=json.loads((OLD/'context_results.json').read_text())
    assert total==within==49*250*249+48*47==previous['selected']+previous['deferred']
    assert shapes=={250:49,48:1}
    cases=json.loads((PRIVATE_OLD/'cases.json').read_text())
    assert len(cases)==12298 and all(r['core']==1 and r['context']==10 for r in cases)
    assert Counter(r['deferred'] for r in cases)=={239:12250,37:48}
    write(work/'historical_binding.private.json',byold)
    result=dict(confirmed=True,batch_sizes=dict(shapes),directed_nonself_pairs=total,
        all_pairs_inside_selector_120_second_window=within,max_batch_timestamp_span_seconds=max(spans),
        cross_family_uid_linked_candidates=cross,all_same_uid_candidates=linked_pairs,
        candidates_without_same_uid=total-linked_pairs,
        selected=previous['selected'],deferred=previous['deferred'],
        cross_batch_uid_groups=sum(len(v)>1 for v in cross_batch.values()),
        selector_path='scripts/phase11b_replay.py:replay -> claim_validation.pipeline.investigate -> investigation.context.select -> ContextIndex.retrieve',
        eligibility='same-source/sensor inventory in 120 seconds; ROUTED_CONTEXT_ONLY gives every routed non-INVESTIGATE event a reason; no substantive relationship is required',
        materialization='Every eligible candidate becomes ContextEntry before budget selection; deferred entries retain metadata, provenance and reasons and recur across singleton cases. Deferred is not lazy.',
        image_rule_results=dict(sigma),historical_event_types=dict(types))
    report('context_diagnostic_counts',result)
    return result


def choose_sample(index,groups,meta,work):
    # Predeclared categories, minimum canonical reference/record ID per category.
    # Written before any successor page/claim/raw drill-down is evaluated.
    candidates=defaultdict(set)
    for ref,members in groups.items():
        fam={m['family'] for m in members}
        if {'conn','dns'}<=fam: candidates['conn_dns'].add(ref)
        if {'conn','ssl'}<=fam: candidates['conn_tls'].add(ref)
        if 'quic' in fam: candidates['quic'].add(ref)
        if any(m['ipv6'] for m in members): candidates['ipv6'].add(ref)
        if max(Counter(m['family'] for m in members).values())>1: candidates['repeated_transactions'].add(ref)
        if index.reference_status(ref)['status']!='RESOLVED': candidates['unresolved_or_conflicting'].add(ref)
    for (ref,) in index.db.execute("SELECT id FROM refs WHERE kind='ZEEK_FILE' ORDER BY id"):
        fam={x[0] for x in index.db.execute('SELECT DISTINCT r.family FROM records r JOIN links l ON r.id=l.record_id WHERE l.ref_id=?',(ref,))}
        if {'http','files'}<=fam: candidates['http_file'].add(ref)
    for (ref,) in index.db.execute("SELECT id FROM refs WHERE kind='ZEEK_CERTIFICATE' ORDER BY id"):
        candidates['certificate'].add(ref)
        if index.reference_status(ref)['status']!='RESOLVED': candidates['unresolved_or_conflicting'].add(ref)
    categories=['conn_dns','conn_tls','http_file','quic','ipv6','repeated_transactions','unresolved_or_conflicting','certificate']
    selection={k:min(candidates[k]) if candidates[k] else None for k in categories}
    missing=sorted(m['id'] for m in meta.values() if not m['uid'])
    selection['missing_uid_record']=missing[0] if missing else None
    protocol=dict(version='deterministic-source-drilldown/1.0.0',
        rule='minimum canonical scoped reference ID per declared category; missing UID: minimum source record ID; all pages enumerated, first three records per reference receive raw/claim drill-down',
        categories=categories+['missing_uid_record'],selection=selection,
        limitations='Previously inspected development capture. No detection efficacy or operational escalation evaluated. Unavailable categories stay unavailable; synthetic tests cover absent conflicts.',
        eligible_counts={k:len(candidates[k]) for k in categories})
    write(work/'sample_selection.private.json',protocol)
    return protocol


def drilldown(index,protocol,work):
    results=[]; raw_n=claims=negative=0
    for category,ref in protocol['selection'].items():
        if ref is None:
            results.append(dict(category=category,status='UNAVAILABLE')); continue
        ids=[]; pages=0
        if category=='missing_uid_record': ids=[ref]
        else:
            cursor=None
            while True:
                page=index.page(ref,limit=7,cursor=cursor); pages+=1
                ids.extend(o.source_record_id for o in page['records']); cursor=page['cursor']
                if not cursor: break
            expected=[x[0] for x in index.db.execute('SELECT DISTINCT record_id FROM links WHERE ref_id=? ORDER BY record_id',(ref,))]
            assert ids==expected and len(ids)==len(set(ids))
        for rid in ids[:3]:
            o=index.get(rid); trace_raw(o,INPUT); raw_n+=1
            for field,fact in o.facts.items():
                assert validate_claim(index,record_id=rid,predicate='SENSOR_REPORTED_FIELD',source_type=o.observation_type,
                    field=field,value=fact.value,entity_id=rid)
                claims+=1
                assert not validate_claim(index,record_id=rid,predicate='SENSOR_REPORTED_FIELD',source_type='wrong_type',
                    field=field,value=fact.value,entity_id=rid)
                negative+=1
            for e in o.endpoints:
                assert validate_claim(index,record_id=rid,predicate='SENSOR_REPORTED_ENDPOINT',source_type=o.observation_type,
                    field=e.source_field,value=e.address,entity_id=e.entity_id)
                claims+=1
            for predicate in ('FILE_TRANSFER_COMPLETED','ENDPOINT_FILE_CREATED','BENIGN','AUTHORIZED'):
                assert not validate_claim(index,record_id=rid,predicate=predicate,source_type=o.observation_type,entity_id=rid)
                negative+=1
        results.append(dict(category=category,status='PASS',records_retrieved=len(ids),pages=pages,raw_drilldowns=min(3,len(ids)),
            reference_status=index.reference_status(ref)['status'] if category!='missing_uid_record' else 'UNAVAILABLE'))
    write(work/'sample_drilldown.private.json',dict(selection=protocol,results=results))
    report('sampled_investigation_results',dict(mode='BOUNDED_SOURCE_VIEW_DRILLDOWN_V1',
        selection_manifest_sha256=sha(work/'sample_selection.private.json'),results=results,
        raw_traceability_passed=raw_n,sensor_report_claims_supported=claims,invalid_semantic_claims_rejected=negative,
        analyst_investigation_candidates='NOT_REEVALUATED',operational_escalations=0,
        historical_incident_investigation='NOT_REPEATED; source observations are not coerced into historical Event types',
        whole_history_incident_replay='NOT_EVALUATED_CAPACITY_LIMIT'))


def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--work',type=Path,default=ROOT/'data/lab_replay_work/phase11c_v1')
    args=parser.parse_args(); work=args.work.resolve()
    assert work.is_relative_to(ROOT/'data')
    assert subprocess.run(['git','check-ignore','-q',str(work)],cwd=ROOT).returncode==0
    assert git('branch','--show-current')=='phase11c/zeek-native-evidence'
    assert git('merge-base',BASE,'HEAD')==BASE
    assert not git('diff','--name-only',BASE,'--',*[p for p in git('ls-tree','-r','--name-only',BASE).splitlines()])
    assert (OUT/'source_mapping_contract.md').is_file()
    work.mkdir(parents=True,exist_ok=False)
    tags_before=git('show-ref','--tags'); historical={str(p.relative_to(ROOT)):sha(p) for p in OLD.glob('*') if p.is_file()}
    reviewed={p.stem:json.loads(p.read_text()) for p in OLD.glob('*.json')}
    assert reviewed['final_report']['decision']  # preserve historical assessment verbatim
    start=perf_counter(); stages={}
    t=perf_counter(); verified=custody(); stages['custody_initial']=perf_counter()-t
    scope=Scope(sensor='phase11b-zeek-sensor',capture=reviewed['input_custody']['dataset_id'])
    files=sorted(INPUT.glob('*.log'))
    t=perf_counter(); index,n,snapshot=build(work/'source.sqlite',scope,files,250); stages['normalization_and_index_250']=perf_counter()-t
    assert n==12310
    counts=Counter(); families=defaultdict(Counter); roles=Counter(); unknown=defaultdict(Counter)
    meta={}; groups=defaultdict(list); times=defaultdict(list); diag=Counter(); raw_ok=0
    t=perf_counter()
    # Independent byte-locator reconstruction against streaming input after index build.
    for p in files:
        with p.open('rb') as stream:
            for o in read_records(p,scope):
                saved=index.get(o.source_record_id); assert saved==o
                assert stream.tell()==o.raw.byte_offset
                raw=stream.read(o.raw.byte_length)
                assert digest(raw)==o.raw.sha256 and json.loads(raw)==o.original_fields
                raw_ok+=1
                counts[o.disposition]+=1; families[o.raw.family][o.disposition]+=1; diag.update(o.diagnostics)
                unknown[o.raw.family].update(o.unmapped_fields.keys())
                for e in o.endpoints:
                    roles[e.role]+=1; roles[e.role+'_ipv'+str(e.ip_version)]+=1
                    assert e.address==o.original_fields[e.source_field]
                if o.timestamp_numeric is not None: times[o.raw.family].append(Decimal(o.timestamp_numeric))
                uid=o.original_fields.get('uid')
                m=dict(id=o.source_record_id,uid=uid,family=o.raw.family,line=o.raw.line,ipv6=any(e.ip_version==6 for e in o.endpoints))
                meta[o.raw.family,o.raw.line]=m
                if uid:
                    ref=identity('zeek_connection',scope.model_dump(),uid); groups[ref].append(m)
    stages['mapping_and_raw_integrity_audit']=perf_counter()-t
    report('mapping_results',dict(version=VERSION,records=n,counts=dict(counts),families={k:dict(v) for k,v in families.items()},
        explicit_types=TYPES,endpoint_coverage=dict(roles),unknown_field_counts={k:dict(v) for k,v in unknown.items()},
        diagnostics=dict(diag),raw_byte_traceback_passed=raw_ok,custody=verified))
    group_counts=Counter(); cross_counts=Counter()
    for ref,members in groups.items():
        status=index.reference_status(ref)['status']; group_counts[status]+=1
        if len({m['family'] for m in members})>1: cross_counts[status]+=1
    assert sum(cross_counts.values())==reviewed['uid_linkage_results']['cross_family_groups']==551
    bykind=Counter(x[0] for x in index.db.execute('SELECT kind FROM refs'))
    relation_counts=dict(index.db.execute('SELECT relation,count(*) FROM links GROUP BY relation'))
    status_by_kind=defaultdict(Counter)
    for ref,kind in index.db.execute('SELECT id,kind FROM refs'):
        status_by_kind[kind][index.reference_status(ref)['status']]+=1
    t=perf_counter(); diagnostic=diagnose_historical(meta,work); stages['historical_harness_diagnosis']=perf_counter()-t
    linkage=dict(version=VERSION,canonical_digest=snapshot,records=n,reference_counts=dict(bykind),
        relation_counts=relation_counts,connection_group_status=dict(group_counts),cross_family_uid_groups=dict(cross_counts),
        reproduced_phase11b_cross_family_groups=551,definition='unique scoped UID with at least two source families; group count is not edge count',
        reference_status_by_kind={k:dict(v) for k,v in status_by_kind.items()},
        cross_historical_batch_uid_groups_resolved=diagnostic['cross_batch_uid_groups'],
        cross_batch_scope='All references built across all files and batches; historical event-to-batch assignments used for this count',
        relation_integrity='PASS',record_pair_edges_created=0,incident_edges_created=0,missing_uid_records=sum(not m['uid'] for m in meta.values()))
    report('source_linkage_results',linkage)
    t=perf_counter(); protocol=choose_sample(index,groups,meta,work); stages['sample_selection']=perf_counter()-t
    t=perf_counter(); drilldown(index,protocol,work); stages['sample_source_view_and_claim_validation']=perf_counter()-t
    t=perf_counter(); partitions=[dict(chunk_size=250,file_order='lexical',digest=snapshot,records=n)]
    for chunk,order in [(1,list(reversed(files))),(97,files[::2]+files[1::2]),(1024,files)]:
        tpart=perf_counter(); other,count,h=build(work/f'partition_{chunk}.sqlite',scope,order,chunk)
        assert count==n and h==snapshot
        partitions.append(dict(chunk_size=chunk,file_order=[p.stem for p in order],digest=h,records=count,seconds=perf_counter()-tpart))
        other.close()
    stages['partition_rebuilds']=perf_counter()-t
    report('partition_invariance_results',dict(status='PASS',partitions=partitions,
        scope='final canonical source records, references, relation bindings and endpoint conflicts only',
        incident_partition_invariance='NOT_EVALUATED'))
    time_rows={k:dict(records_with_numeric_ts=len(v),span_seconds=str(max(v)-min(v)),
        within_file_reversals=sum(b<a for a,b in zip(v,v[1:])),meaning=TIME_MEANINGS.get(k,'unmapped')) for k,v in times.items()}
    overall=[t for v in times.values() for t in v]
    report('time_diagnostic_counts',dict(families=time_rows,mixed_timestamp_span_seconds=str(max(overall)-min(overall)),
        actual_collection_duration='NOT_VERIFIED',directory_duration_label='historical label only'))
    t=perf_counter(); assert custody()==verified; stages['custody_final']=perf_counter()-t
    assert tags_before==git('show-ref','--tags')
    assert historical=={str(p.relative_to(ROOT)):sha(p) for p in OLD.glob('*') if p.is_file()}
    installed=[Path('/usr/share/zeek')/p for p in ['base/protocols/conn/main.zeek','base/protocols/dns/main.zeek',
        'base/protocols/http/main.zeek','base/protocols/http/entities.zeek','base/protocols/ssl/main.zeek',
        'base/protocols/ssl/files.zeek','base/frameworks/files/main.zeek','base/protocols/quic/main.zeek','base/files/x509/main.zeek']]
    report('integrity_manifest',dict(starting_head=BASE,branch=git('branch','--show-current'),version=VERSION,
        historical_files_sha256=historical,historical_files_unchanged=True,historical_tags_unchanged=True,
        tag_targets=dict(line.split()[::-1] for line in tags_before.splitlines()),
        installed_source_contract_sha256={str(p):sha(p) for p in installed},
        source_contract_sha256=sha(OUT/'source_mapping_contract.md'),source_custody=verified,
        private_storage='ignored data/lab_replay_work; source values and selection IDs not published',
        EXPERIMENTAL_PROVIDER_CALLS=0,ATTACK_EXECUTION=0,CONTAINMENT_ACTIONS=0,
        LOCAL_MODEL_DECISION='STOP_LOCAL_MODEL_LINE',FRONTIER_COMPARATOR='NOT_JUSTIFIED_YET',
        model_activity_note='Codex model-assisted engineering; no experimental inference calls'))
    elapsed=perf_counter()-start
    report('performance_results',dict(records_per_build=n,builds=4,build_normalized_record_occurrences=4*n,
        independent_raw_audit_normalizations=n,sample_raw_replay_normalizations=18,
        total_normalized_record_occurrences=5*n+18,
        primary_normalization_index_seconds=stages['normalization_and_index_250'],
        primary_records_per_second=n/stages['normalization_and_index_250'],wall_seconds=elapsed,stages_seconds=stages,
        peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        peak_rss_definition='single audit Python process lifetime high-water mark; Linux KiB',
        sqlite_bytes=sum(p.stat().st_size for p in work.glob('*.sqlite')),
        scope='custody, four source-index builds, independent all-record trace check, historical eligibility diagnostics, bounded source drill-down',
        unmeasured=['whole-history incident replay','exhaustive successor investigation','detection efficacy','combined system RSS','per-family CPU attribution'],
        WHOLE_HISTORY_INCIDENT_REPLAY='NOT_EVALUATED_CAPACITY_LIMIT'))
    index.close()
    print(json.dumps(dict(status='PASS',records=n,counts=dict(counts),cross_family_groups=dict(cross_counts),
        endpoint_coverage=dict(roles),partition_invariance='PASS',seconds=elapsed)))


if __name__=='__main__': main()
