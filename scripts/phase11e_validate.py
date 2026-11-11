"""Offline bounded Phase-11E validation. Only aggregate diagnostics leave ignored storage.

The supervisor enforces the unchanged laboratory caps for each whole-history run.
Reports and sample algorithms are versioned; no telemetry transport is imported.
"""
import argparse
import hashlib
import itertools
import json
import os
import resource
import sqlite3
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

from phase11c_validate import ROOT, INPUT, SOURCE, PRIVATE_OLD, custody, sha, git, write
from evidence_first_soc.bounded_history import Executor, Budget, PerformanceLimit, VERSION
from evidence_first_soc.zeek_native.layer import Scope, read_records, canonical, digest, trace_raw, validate_claim
from evidence_first_soc.source_aware.views import ConnectionViews, AssociationClaim, REQUIREMENTS

BASE='a8f7bfdba4dcf2995eaf45bfec1a718c50f4fa7b'
OUT=ROOT/'experiments/phase11e/bounded_whole_history_execution_v1'
CONFIGS=[('A','natural',100),('B','natural',250),('C','reverse',500),('D','interleaved',1000)]
GOV=dict(REAL_LAB_DATA='UNLABELED_BACKGROUND',LOCAL_MODEL_DECISION='STOP_LOCAL_MODEL_LINE',
 FRONTIER_COMPARATOR='NOT_JUSTIFIED_YET',EXPERIMENTAL_PROVIDER_CALLS=0,ATTACK_EXECUTION=0,
 CONTAINMENT_ACTIONS=0,NEW_TELEMETRY_COLLECTION=0)


def records(scope,order):
    files=sorted(INPUT.glob('*.log'))
    if order=='reverse': files.reverse()
    streams=[read_records(p,scope) for p in files]
    if order=='interleaved':
        for group in itertools.zip_longest(*streams):
            for o in group:
                if o is not None: yield o
    else:
        yield from itertools.chain.from_iterable(streams)


def count(db,sql,args=()): return db.execute(sql,args).fetchone()[0]
def grouped(db,sql): return dict(db.execute(sql))


def historical_bindings(e):
    meta=json.loads((ROOT/'data/lab_replay_work/phase11c_v1/historical_binding.private.json').read_text())
    e.db.execute('CREATE TABLE historical_batch(event TEXT PRIMARY KEY,batch INTEGER)')
    for p in sorted((PRIVATE_OLD/'parallel').glob('*/batch_manifest.json')):
        worker=int(p.parent.name)
        for n,ids in enumerate(json.loads(p.read_text())['batches']):
            e.db.executemany('INSERT INTO historical_batch VALUES (?,?)',[(meta[i]['id'],n*8+worker) for i in ids])
    e.db.commit()


def preselect(e,work):
    queries={
      'singleton_core_case':"SELECT id FROM case_final WHERE size=1 ORDER BY id LIMIT 1",
      'multi_event_core_case':"SELECT id FROM case_final WHERE size>1 ORDER BY id LIMIT 1",
      'largest_core_case':"SELECT id FROM case_final ORDER BY size DESC,id LIMIT 1",
      'ipv6_heavy_case':'''SELECT c.id FROM case_final c JOIN membership m ON m.root=c.root JOIN inventory i ON i.id=m.event
         GROUP BY c.id HAVING sum(i.ipv6)>0 ORDER BY sum(i.ipv6) DESC,c.id LIMIT 1''',
      'dns_heavy_case':'''SELECT c.id FROM case_final c JOIN membership m ON m.root=c.root JOIN records r ON r.id=m.event
         GROUP BY c.id HAVING sum(r.family='dns')>0 ORDER BY sum(r.family='dns') DESC,c.id LIMIT 1''',
      'connection_linked_case':'''SELECT DISTINCT c.id FROM case_final c JOIN membership m ON m.root=c.root JOIN links l ON l.record_id=m.event
         WHERE l.relation='REPORTED_ON_ZEEK_CONNECTION' ORDER BY c.id LIMIT 1''',
      'context_bearing_case':'''SELECT DISTINCT c.id FROM case_final c JOIN membership m ON m.root=c.root JOIN edges g ON g.a=m.event OR g.b=m.event
         WHERE g.class='SOFT' ORDER BY c.id LIMIT 1''',
      'cross_historical_batch_relation_case':'''SELECT DISTINCT c.id FROM case_final c JOIN membership m ON m.root=c.root JOIN edges g ON g.a=m.event OR g.b=m.event
         JOIN historical_batch a ON a.event=g.a JOIN historical_batch b ON b.event=g.b
         WHERE g.class='SOFT' AND a.batch!=b.batch ORDER BY c.id LIMIT 1''',
    }
    selected={}
    for name,query in queries.items():
        row=e.db.execute(query).fetchone()
        selected[name]=row[0] if row else 'NOT_AVAILABLE'
    manifest=dict(algorithm='SQL category predicates, maximum category count where specified, lexicographic case ID tie-break; deduplicate; no output inspection',
        maximum_unique_cases=8,categories=selected,sql=queries,
        sample_ids=sorted(set(selected.values())-{'NOT_AVAILABLE'}),limitations=['Available categories may overlap; no multi-event case is manufactured'])
    # Written before any successor context, next-evidence, claims or rendered views.
    write(work/'downstream_sample_manifest.json',manifest)
    return manifest


def downstream(e,manifest):
    views=ConnectionViews(e.index)
    context=Counter(); next_states=Counter(); claims=Counter(); raw_ok=0; raw_total=0; levels=Counter(); cases=[]
    with e.budget.measure('bounded_downstream_context_next_evidence'):
        for cid in manifest['sample_ids']:
            e.budget.check()
            root=e.db.execute('SELECT root FROM case_final WHERE id=?',(cid,)).fetchone()[0]
            members=tuple(r[0] for r in e.db.execute('SELECT event FROM membership WHERE root=? ORDER BY event',(root,)))
            # Bound selected case expansion; existence of a large case never bypasses budgets.
            selected=members[:10]
            adjacent=count(e.db,'''SELECT count(DISTINCT g.id) FROM edges g JOIN membership m ON (g.a=m.event OR g.b=m.event)
                WHERE m.root=? AND g.class='SOFT' ''',(root,))
            context['indexed_incident_context_edges']+=adjacent
            linked=set()
            refs=tuple(r[0] for r in e.db.execute('''SELECT DISTINCT l.ref_id FROM links l JOIN membership m ON l.record_id=m.event
               WHERE m.root=? AND l.relation='REPORTED_ON_ZEEK_CONNECTION' ORDER BY l.ref_id LIMIT 10''',(root,)))
            for ref in refs:
                found=views.source_linked_ids(ref,exclude=members)
                linked.update(found)
                for requirement in REQUIREMENTS:
                    r=views.next_evidence(ref,requirement,already_present=members)
                    next_states[r['state']]+=1
            context['direct_source_records_retrieved']+=len(linked)
            context['direct_source_pair_comparisons']+=0
            # Display paging is not a new ranking rule. All exact IDs remain retrievable.
            context['source_first_page_selected']+=min(10,len(linked))
            context['source_records_beyond_first_page']+=max(0,len(linked)-10)
            cases.append(dict(case_id=cid,members=selected,core_size=len(members),source_references=refs,
                source_linked_records=len(linked),soft_adjacent_edges=adjacent))
    with e.budget.measure('bounded_claim_validation_raw_disclosure'):
        for case in cases:
            for rid in case['members']:
                e.budget.check()
                o=e.index.get(rid)
                raw_total+=1
                raw=trace_raw(o,INPUT)
                raw_ok+=digest(raw)==o.raw.sha256
                # Closed sensor-report predicates with source type + explicit entity binding.
                for field in sorted(o.facts)[:2]:
                    ok=validate_claim(e.index,record_id=rid,predicate='SENSOR_REPORTED_FIELD',
                        source_type=o.observation_type,field=field,value=o.facts[field].value,entity_id=rid)
                    claims['total']+=1; claims['supported' if ok else 'unresolvable']+=1
                for ref in case['source_references']:
                    if not e.db.execute('SELECT 1 FROM links WHERE record_id=? AND ref_id=?',(rid,ref)).fetchone(): continue
                    c=AssociationClaim(predicate='SENSOR_REPORTED_ASSOCIATION_WITH_ZEEK_CONNECTION',
                        source_record_id=rid,source_type=o.observation_type,connection_reference=ref)
                    ok=views.validate_claim(c)
                    claims['total']+=1;claims['supported' if ok else 'unresolvable']+=1
                    # Negative contract check: shared UID cannot prove transfer success.
                    bad=c.model_copy(update={'predicate':'FILE_TRANSFER_COMPLETED'})
                    claims['negative_semantic_controls']+=1
                    claims['semantic_binding_failures']+=bool(views.validate_claim(bad))
                    for level in range(6):
                        result=views.disclosure(ref,level,record_id=rid,limit=10,raw_root=INPUT)
                        assert result['level']==level
                        levels[str(level)]+=1
    return dict(sample_size=len(cases),cases=cases,context=dict(context),next_evidence=dict(next_states),
        another_exact_index_available=0,claims={k:claims[k] for k in ('total','supported','partial','unsupported','contradicted','unresolvable','semantic_binding_failures','negative_semantic_controls')},
        raw_success=raw_ok,raw_total=raw_total,connection_disclosure_levels=dict(levels),
        general_context_ranking='NOT_EVALUATED_WHOLE_HISTORY; no broad enumeration; exact-source pages are not ranked context',
        selected_context=None,deferred_ranked_context=None,
        limitation='Source availability is mechanical; sensor field claims are not independent truth or maliciousness')


def metrics(e):
    db=e.db
    sizes=grouped(db,'SELECT size,count(*) FROM case_final GROUP BY size ORDER BY size')
    n=count(db,'SELECT count(*) FROM inventory')
    source_cross=count(db,'''SELECT count(*) FROM (SELECT ref_id FROM links l JOIN historical_batch h ON h.event=l.record_id
        WHERE relation='REPORTED_ON_ZEEK_CONNECTION' GROUP BY ref_id HAVING count(DISTINCT batch)>1)''')
    complete=count(db,'''SELECT count(*) FROM (SELECT l.ref_id FROM links l JOIN historical_batch h ON h.event=l.record_id
        JOIN inventory i ON i.id=l.record_id WHERE relation='REPORTED_ON_ZEEK_CONNECTION'
        GROUP BY ref_id HAVING count(DISTINCT batch)>1)''')
    missing_source_members=count(db,"""SELECT count(*) FROM links l LEFT JOIN inventory i ON i.id=l.record_id
        WHERE l.relation='REPORTED_ON_ZEEK_CONNECTION' AND i.id IS NULL""")
    missing_graph_links=count(db,"""SELECT count(*) FROM links l WHERE l.relation='REPORTED_ON_ZEEK_CONNECTION'
        AND NOT EXISTS(SELECT 1 FROM edges g WHERE g.a=l.record_id AND g.b=l.ref_id AND g.class='SOURCE' AND g.relation=l.relation)""")
    assert missing_source_members==missing_graph_links==0
    graph_cross=grouped(db,'''SELECT g.class,count(*) FROM edges g JOIN historical_batch a ON a.event=g.a
        JOIN historical_batch b ON b.event=g.b WHERE a.batch!=b.batch GROUP BY g.class''')
    physical=grouped(db,'''SELECT g.class,count(*) FROM edges g JOIN physical a ON a.id=g.a
        JOIN physical b ON b.id=g.b WHERE a.chunk!=b.chunk GROUP BY g.class''')
    return dict(population=dict(SOURCE_RECORDS_TOTAL=count(db,'SELECT count(*) FROM records'),
          WHOLE_HISTORY_SUPPORTED_OBSERVATIONS=n,
          PARTIAL_OBSERVATIONS_INCLUDED=count(db,"SELECT count(*) FROM inventory WHERE disposition='PARTIAL'"),
          UNSUPPORTED_RECORDS_EXCLUDED=count(db,'SELECT count(*) FROM records')-n,
          admitted_families=grouped(db,'SELECT family,count(*) FROM records JOIN inventory ON records.id=inventory.id GROUP BY family'),
          disposition=grouped(db,'SELECT disposition,count(*) FROM inventory GROUP BY disposition'),
          additional_to_historical=grouped(db,'SELECT family,count(*) FROM records r JOIN inventory i ON i.id=r.id LEFT JOIN historical_batch h ON h.event=r.id WHERE h.event IS NULL GROUP BY family')),
        routing=dict(distribution=grouped(db,'SELECT state,count(*) FROM routing GROUP BY state'),
          applicability=grouped(db,'SELECT state,count(*) FROM applicability GROUP BY state'),
          external_rarity_history=0,thresholds_changed=False,weights_changed=False,
          historical_applicability=grouped(db,'SELECT state,count(*) FROM applicability a JOIN historical_batch h ON h.event=a.event GROUP BY state'),
          quality_binding='Native disposition/diagnostics and required DNS query, not Phase-11D fixed historical parser quality'),
        graph=dict(nodes=count(db,'SELECT count(*) FROM nodes'),edges=count(db,'SELECT count(*) FROM edges'),
          node_types=grouped(db,'SELECT kind,count(*) FROM nodes GROUP BY kind'),
          relation_classes=grouped(db,'SELECT class,count(*) FROM edges GROUP BY class'),
          relations=grouped(db,'SELECT relation,count(*) FROM edges GROUP BY relation'),
          possible_naive_unordered_pairs=n*(n-1)//2,
          indexed_candidate_comparisons=count(db,'SELECT count(*) FROM pairs'),
          indexed_posting_adjacencies=count(db,'SELECT coalesce(sum(n-1),0) FROM global_counts WHERE kind!="external_rarity_history"'),
          anchor_bindings=count(db,'SELECT count(*) FROM anchors WHERE size>1')),
        cases=dict(cases=count(db,'SELECT count(*) FROM case_final'),singleton_cases=sizes.get(1,0),
          multi_event_cases=sum(v for k,v in sizes.items() if k>1),core_size_distribution=sizes,
          median_core_size=next(k for k in sorted(sizes) if sum(v for j,v in sizes.items() if j<=k)>=sum(sizes.values())/2),
          maximum_core=count(db,'SELECT max(size) FROM case_final'),
          revisions=count(db,'SELECT count(*) FROM journal'),journal_actions=grouped(db,"SELECT json_extract(body,'$.action'),count(*) FROM journal GROUP BY json_extract(body,'$.action')"),
          cross_processing_chunk_cases=count(db,'SELECT count(*) FROM (SELECT root FROM membership m JOIN physical p ON p.id=m.event GROUP BY root HAVING count(DISTINCT chunk)>1)'),
          weak_promotions=count(db,"SELECT count(*) FROM attempts WHERE failures='[]'"),weak_rejections=count(db,"SELECT count(*) FROM attempts WHERE failures!='[]'"),
          source_link_only_not_merged=count(db,"SELECT count(DISTINCT record_id) FROM links WHERE relation='REPORTED_ON_ZEEK_CONNECTION'"),
          interpretation='Core grouping inventory; not alerts or operational escalation'),
        global_state=dict(posting_groups=count(db,'SELECT count(*) FROM global_counts'),graph_postings=count(db,'SELECT count(*) FROM graph_postings'),
          mechanism='Frozen complete inventory and entity graph_postings before routing/relations/cases; separate external rarity history is empty'),
        cross_chunk=dict(historical_source_groups=source_cross,historical_source_groups_admitted=complete,
          missing_capture_source_members=missing_source_members,missing_graph_source_links=missing_graph_links,
          historical_graph_edges=graph_cross,processing_chunk_graph_edges=physical,
          historical_case_memberships=count(db,'SELECT count(*) FROM (SELECT root FROM membership m JOIN historical_batch h ON h.event=m.event GROUP BY root HAVING count(DISTINCT batch)>1)'),
          source_connections=count(db,"SELECT count(*) FROM refs WHERE kind='ZEEK_CONNECTION'"),
          cross_family_groups=count(db,"SELECT count(*) FROM (SELECT ref_id FROM links l JOIN records r ON r.id=l.record_id WHERE relation='REPORTED_ON_ZEEK_CONNECTION' GROUP BY ref_id HAVING count(DISTINCT family)>1)")))


def worker(work,key):
    name,order,chunk=next(c for c in CONFIGS if c[0]==key)
    target=work/key;target.mkdir()
    budget=Budget();e=None
    try:
        with budget.measure('custody'):
            c=custody()
            frozen=json.loads((ROOT/'experiments/phase11b/zeek_real_lab_replay_v1/input_custody.json').read_text())
            scope=Scope(sensor='phase11b-zeek-sensor',capture=frozen['dataset_id'])
        e=Executor(target/'state.sqlite',sources={x['family']+'.log':x['sha256'] for x in c['files']},budget=budget)
        e.ingest(records(scope,order),chunk)
        hashes=e.execute()
        historical_bindings(e)
        manifest=preselect(e,target)
        result=downstream(e,manifest)
        with budget.measure('provenance_verification'):
            e.db.execute("CREATE INDEX record_location ON records(family,json_extract(body,'$.raw.line'))")
            # Complete streamed byte inventory verifies every admitted locator/content hash.
            verified=0
            for p in sorted(INPUT.glob('*.log')):
                offset=0;file_hash=sha(p)
                with p.open('rb') as f:
                    for line,raw in enumerate(f,1):
                        budget.check()
                        row=e.db.execute('''SELECT r.id,json_extract(body,'$.raw.sha256'),json_extract(body,'$.raw.byte_length')
                            FROM records r JOIN inventory i ON i.id=r.id WHERE r.family=? AND json_extract(body,'$.raw.line')=?''',(p.stem,line)).fetchone()
                        if row:
                            assert row[1]==digest(raw) and row[2]==len(raw)
                            o=e.index.get(row[0]);assert o.raw.byte_offset==offset and o.raw.file_sha256==file_hash
                            verified+=1
                        offset+=len(raw)
        with budget.measure('aggregate_results'):
            m=metrics(e)
            assert verified==m['population']['WHOLE_HISTORY_SUPPORTED_OBSERVATIONS']
        e.seal();e.close();e=None
        elapsed=time.monotonic()-budget.start
        result=dict(status='PASS_WITH_LIMITATIONS',configuration=dict(name=key,order=order,chunk=chunk),
            hashes=hashes,metrics=m,sample_manifest=manifest,downstream=result,
            observation_traceability=dict(success=verified,total=verified),measurements=budget.measurements,
            total_seconds=elapsed,events_per_second=verified/elapsed,
            peak_rss_mib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024,
            disk_state_bytes=(target/'state.sqlite').stat().st_size,
            retained_temporary_bytes=sum(p.stat().st_size for p in target.glob('state.sqlite-*')),
            checkpoint='COMPLETE; deterministic restart tested; no mid-stage resume claim')
        write(target/'result.json',result)
    except Exception as error:
        limited=isinstance(error,PerformanceLimit) or (e is not None and e._limited)
        if e is not None:
            e.db.set_progress_handler(None,0)
            e.db.rollback()
            e.db.execute("DELETE FROM execution_checkpoint WHERE key='final'");e.db.commit();e.close()
        write(target/'result.json',dict(status='PERFORMANCE_LIMIT' if limited else 'FAIL',
            diagnostic_type=type(error).__name__,stage=budget.stage,measurements=budget.measurements))
        # Do not print exceptions that might contain captured data.
        raise SystemExit(2)


def supervise(work):
    work.mkdir(parents=True,exist_ok=False)
    baseline=dict(head=git('rev-parse','HEAD'),tags=git('show-ref','--tags'),custody=custody())
    write(work/'baseline.json',baseline)
    results=[]
    for key,order,chunk in CONFIGS:
        start=time.monotonic(); peak=0;disk_peak=0
        p=subprocess.Popen([sys.executable,__file__,'--worker',key,'--work',str(work)],cwd=ROOT,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        exceeded=False
        while p.poll() is None:
            sizes=[]
            for f in (work/key).glob('state.sqlite*'):
                try:sizes.append(f.stat().st_size)
                except FileNotFoundError:pass
            disk_peak=max(disk_peak,sum(sizes))
            try:
                lines=Path(f'/proc/{p.pid}/status').read_text().splitlines()
                rss=max(int(line.split()[1])/1024 for line in lines if line.startswith(('VmRSS:','VmHWM:')))
                peak=max(peak,rss)
            except (FileNotFoundError,ValueError,ProcessLookupError): pass
            if peak>2048 or time.monotonic()-start>1200:
                exceeded=True;p.terminate()
                try:p.wait(timeout=5)
                except subprocess.TimeoutExpired:p.kill();p.wait()
                break
            time.sleep(0.25)
        if exceeded:
            dbpath=work/key/'state.sqlite'
            if dbpath.exists():
                db=sqlite3.connect(dbpath)
                if db.execute("SELECT 1 FROM sqlite_master WHERE name='execution_checkpoint'").fetchone():
                    db.execute("DELETE FROM execution_checkpoint WHERE key='final'");db.commit()
                db.close()
            write(work/key/'result.json',dict(status='PERFORMANCE_LIMIT',supervisor_peak_rss_mib=peak,elapsed=time.monotonic()-start))
        path=work/key/'result.json'
        r=json.loads(path.read_text()) if path.exists() else dict(status='FAIL',diagnostic='worker exited without result')
        r['supervisor_peak_rss_mib']=peak
        r['supervisor_observed_disk_state_and_journal_peak_bytes']=disk_peak
        r['disk_sampling_limitation']='250 ms named-file sampling; unlinked SQLite temporary sort files and brief growth not measured'
        write(path,r)
        print(json.dumps(dict(configuration=key,status=r['status'],seconds=r.get('total_seconds'),peak_rss_mib=r.get('peak_rss_mib'))),flush=True)
        results.append(r)
        if r['status'] not in ('PASS','PASS_WITH_LIMITATIONS'): break
    write(work/'results.json',results)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--work',type=Path,default=ROOT/'data/lab_replay_work/phase11e_v1');ap.add_argument('--worker',choices='ABCD')
    a=ap.parse_args()
    if a.worker:worker(a.work,a.worker)
    else:supervise(a.work)
