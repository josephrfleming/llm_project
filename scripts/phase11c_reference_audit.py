"""Independent complete reference/pagination audit of the finalized local index."""
import argparse
import json
import resource
from collections import Counter,defaultdict
from time import perf_counter
from phase11c_validate import ROOT,OUT,PRIVATE_OLD,write,sha
from evidence_first_soc.zeek_native.layer import SourceIndex,validate_claim


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--work',default=str(ROOT/'data/lab_replay_work/phase11c_v1'))
    args=parser.parse_args()
    from pathlib import Path
    work=Path(args.work).resolve()
    assert work.is_relative_to(ROOT/'data')
    start=perf_counter(); index=SourceIndex(work/'source.sqlite')
    before=index.canonical_digest()
    summary=json.loads((OUT/'source_linkage_results.json').read_text())
    assert before==summary['canonical_digest']
    counts=Counter(); private=[]; id_to_batch={}
    old_binding=json.loads((work/'historical_binding.private.json').read_text())
    for path in sorted((PRIVATE_OLD/'parallel').glob('*/batch_manifest.json')):
        for n,batch in enumerate(json.loads(path.read_text())['batches']):
            for eid in batch: id_to_batch[old_binding[eid]['id']]=n*8+int(path.parent.name)
    allowed={
        'REPORTED_ON_ZEEK_CONNECTION': ('ZEEK_CONNECTION',{'conn','dns','http','ssl','files','quic','ntp','weird'},{'uid'}),
        'ANALYZES_ZEEK_FILE': ('ZEEK_FILE',{'files'},{'fuid'}),
        'EXTRACTED_FROM_ZEEK_FILE': ('ZEEK_FILE',{'files'},{'parent_fuid'}),
        'HTTP_REFERENCES_ZEEK_FILE': ('ZEEK_FILE',{'http'},{'orig_fuids','resp_fuids'}),
        'REPORTS_ZEEK_CERTIFICATE': ('ZEEK_CERTIFICATE',{'x509'},{'fingerprint'}),
        'TLS_REFERENCES_ZEEK_CERTIFICATE': ('ZEEK_CERTIFICATE',{'ssl'},{'cert_chain_fps','client_cert_chain_fps'}),
    }
    # Every edge checked against source field, family, namespace, value and position.
    for rid,ref,relation,field,pos,defines in index.db.execute('SELECT * FROM links ORDER BY record_id,ref_id,field,position'):
        o=index.get(rid)
        kind,value=index.db.execute('SELECT kind,value FROM refs WHERE id=?',(ref,)).fetchone()
        expected_kind,families,fields=allowed[relation]
        assert kind==expected_kind and o.raw.family in families and field in fields
        source=o.original_fields[field]
        assert (source[pos] if pos>=0 else source)==value
        assert defines==int(relation in ('ANALYZES_ZEEK_FILE','REPORTS_ZEEK_CERTIFICATE') or (relation=='REPORTED_ON_ZEEK_CONNECTION' and o.raw.family=='conn'))
        assert validate_claim(index,record_id=rid,predicate='SENSOR_REPORTED_REFERENCE',source_type=o.observation_type,
            field=field,value=value,entity_id=ref)
        assert not validate_claim(index,record_id=rid,predicate='SENSOR_REPORTED_REFERENCE',source_type=o.observation_type,
            field=field,value=value,entity_id=rid)
        counts['semantic_reference_claims_passed']+=1
        counts['wrong_entity_claims_rejected']+=1
    # Audit each posting list under two page sizes, independent SQL oracle.
    for ref,kind in index.db.execute('SELECT id,kind FROM refs ORDER BY id'):
        expected=[x[0] for x in index.db.execute('SELECT DISTINCT record_id FROM links WHERE ref_id=? ORDER BY record_id',(ref,))]
        for limit in (7,113):
            ids=[]; cursor=None; pages=0
            while True:
                p=index.page(ref,limit=limit,cursor=cursor)
                ids.extend(o.source_record_id for o in p['records']); pages+=1; cursor=p['cursor']
                if not cursor: break
            assert ids==expected and len(ids)==len(set(ids))
            counts['pages_verified']+=pages
            counts['reference_page_reconstructions']+=1
            if pages>1: counts['multi_page_reconstructions']+=1
        batches={id_to_batch[rid] for rid in expected if rid in id_to_batch}
        if kind=='ZEEK_CONNECTION' and len(batches)>1:
            counts['cross_historical_batch_groups_retrieved']+=1
            counts['cross_historical_batch_record_occurrences_retrieved']+=len(expected)
        private.append(dict(reference=ref,records=len(expected),historical_batches=sorted(batches)))
    assert counts['cross_historical_batch_groups_retrieved']==18
    assert index.canonical_digest()==before
    index.close()
    write(work/'reference_audit.private.json',private)
    result=dict(status='PASS',counts=dict(counts),private_details_sha256=sha(work/'reference_audit.private.json'),
        seconds=perf_counter()-start,peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        scope='all source references; no incident grouping, ranking, provider calls or exhaustive investigations')
    write(OUT/'reference_audit_results.json',result)
    summary['complete_reference_audit']=dict(status='PASS',**dict(counts))
    write(OUT/'source_linkage_results.json',summary)
    performance=json.loads((OUT/'performance_results.json').read_text())
    performance.update(supplemental_reference_audit_seconds=result['seconds'],
        supplemental_reference_audit_peak_rss_kib=result['peak_rss_kib'],
        total_sequential_audit_process_seconds=performance['wall_seconds']+result['seconds'],
        supplemental_scope=result['scope'])
    write(OUT/'performance_results.json',performance)
    print(json.dumps(result))


if __name__=='__main__': main()
