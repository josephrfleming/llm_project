"""Freeze-gated offline synthetic and bounded real rule validation. Safe counts only."""
import argparse
import json
import resource
import sqlite3
import time
from collections import Counter
from pathlib import Path
from types import FunctionType
from phase11c_validate import ROOT,INPUT,custody,write,sha,git
import phase11e_validate as historical
from evidence_first_soc.bounded_history import Budget,PerformanceLimit
from evidence_first_soc.zeek_detection.executor import DetectionExecutor
from evidence_first_soc.zeek_detection.rules import ARTIFACTS,load,evaluate,verify_match,frozen_hash
from evidence_first_soc.zeek_native.layer import Scope,read_records,digest


def synthetic():
    rule_hash=frozen_hash();rules={r.loaded.reference.rule_id:r for r in load()}
    work=ROOT/'data/lab_replay_work/phase11f_synthetic'
    work.mkdir(parents=True,exist_ok=True)
    results=[]
    for p in sorted((ROOT/'tests/fixtures/zeek_detection').glob('*.json')):
        for f in json.loads(p.read_text()):
            directory=work/f['fixture_id'];directory.mkdir(exist_ok=True)
            path=directory/(f['source_family']+'.log');path.write_text(json.dumps(f['record'])+'\n')
            o=next(read_records(path,Scope(sensor='synthetic',capture=f['fixture_id'])))
            r=evaluate(rules[f['rule_id']],o)
            ok=r.applicability.value==f['expected_applicability'] and r.predicate==f['expected_predicate']
            proof=verify_match(rules[f['rule_id']],o,r,directory) if r.predicate=='MATCH' else None
            results.append(dict(fixture_id=f['fixture_id'],rule_id=f['rule_id'],category=f['category'],
                expected_applicability=f['expected_applicability'],actual_applicability=r.applicability.value,
                expected_predicate=f['expected_predicate'],actual_predicate=r.predicate,passed=ok,match_proof=proof))
    mismatch=sum(not r['passed'] for r in results)
    d=dict(rule_set_sha256=rule_hash,SYNTHETIC_RULE_EXPECTATION_MISMATCHES=mismatch,total=len(results),
        results=results,categories={k:dict(total=sum(r['category']==k for r in results),passed=sum(r['category']==k and r['passed'] for r in results)) for k in sorted({r['category'] for r in results})})
    write(ARTIFACTS/'synthetic_validation_results.json',d)
    mutations=[r for r in results if r['category'].startswith('MUTATE_')]
    write(ARTIFACTS/'mutation_test_results.json',dict(rule_set_sha256=rule_hash,total=len(mutations),passed=sum(r['passed'] for r in mutations),results=mutations))
    assert mismatch==0
    print(json.dumps(dict(synthetic_fixtures=len(results),mismatches=mismatch,mutations=len(mutations),rule_set_sha256=rule_hash)),flush=True)


def worker(work,key):
    name,order,chunk=next(c for c in historical.CONFIGS if c[0]==key)
    target=work/key;target.mkdir();budget=Budget();e=None
    try:
        freeze=frozen_hash()
        synth=json.loads((ARTIFACTS/'synthetic_validation_results.json').read_text())
        assert synth['rule_set_sha256']==freeze and synth['SYNTHETIC_RULE_EXPECTATION_MISMATCHES']==0
        with budget.measure('custody'):
            c=custody();base=json.loads((ROOT/'experiments/phase11b/zeek_real_lab_replay_v1/input_custody.json').read_text())
            scope=Scope(sensor='phase11b-zeek-sensor',capture=base['dataset_id'])
        e=DetectionExecutor(target/'state.sqlite',sources={x['family']+'.log':x['sha256'] for x in c['files']},budget=budget)
        e.ingest(historical.records(scope,order),chunk);hashes=e.execute()
        byid={r.loaded.reference.rule_id:r for r in e.native_rules}
        safe_matches=[]
        with budget.measure('match_source_validation'):
            for rid,rule in e.db.execute("SELECT event,rule FROM native_results WHERE predicate='MATCH' ORDER BY event,rule"):
                budget.check();o=e.index.get(rid);result=evaluate(byid[rule],o)
                safe_matches.append(verify_match(byid[rule],o,result,INPUT))
        # Raw match objects/values never leave ignored local state; only safe IDs/field names do.
        with budget.measure('native_result_aggregation'):
            db=e.db
            counts=lambda q:dict(db.execute(q))
            count=lambda q:db.execute(q).fetchone()[0]
            by_rule={}
            for rid,rule in byid.items():
                rows=list(db.execute('SELECT applicability,predicate,count(*) FROM native_results WHERE rule=? GROUP BY applicability,predicate',(rid,)))
                by_rule[rid]=dict(title=rule.contract['title'],family=rule.contract['source_family'],counts=[dict(applicability=a,predicate=p,count=n) for a,p,n in rows])
            transitions=[dict(before=b,after=a,matched=bool(m),count=n) for b,a,m,n in db.execute('''SELECT p.state,r.state,
                EXISTS(SELECT 1 FROM native_results n WHERE n.event=r.id AND predicate='MATCH'),count(*)
                FROM routing r JOIN pre_native_routing p ON p.id=r.id GROUP BY p.state,r.state,3''')]
            reasons=Counter()
            for (body,) in db.execute("SELECT body FROM native_results WHERE applicability='APPLICABLE_BUT_MISSING_REQUIRED_FIELD' OR predicate='MALFORMED_INPUT'"):
                obj=json.loads(body)
                reasons.update(obj['missing_fields']);reasons.update(obj['malformed_fields'])
            metrics=dict(admitted=count('SELECT count(*) FROM inventory'),source_records=count('SELECT count(*) FROM records'),
                pairs=count('SELECT count(*) FROM native_results'),applicability=counts('SELECT applicability,count(*) FROM native_results GROUP BY applicability'),
                predicates=counts('SELECT predicate,count(*) FROM native_results WHERE predicate IS NOT NULL GROUP BY predicate'),
                predicate_evaluations=count("SELECT count(*) FROM native_results WHERE json_extract(body,'$.predicate_evaluated')=1"),
                by_rule=by_rule,missing_or_malformed_fields=dict(reasons),
                matches_by_family=counts("SELECT r.family,count(*) FROM native_results n JOIN records r ON r.id=n.event WHERE predicate='MATCH' GROUP BY r.family"),
                routing_before=counts('SELECT state,count(*) FROM pre_native_routing GROUP BY state'),
                routing_after=counts('SELECT state,count(*) FROM routing GROUP BY state'),routing_transitions=transitions,
                cases=count('SELECT count(*) FROM case_final'),largest_core=count('SELECT max(size) FROM case_final'),
                incident_hard_edges=count("SELECT count(*) FROM edges WHERE class='INCIDENT_HARD'"),
                source_relations=count("SELECT count(*) FROM edges WHERE class='SOURCE'"),
                match_source_traceability=dict(success=len(safe_matches),total=count("SELECT count(*) FROM native_results WHERE predicate='MATCH'")),
                safe_matches=safe_matches)
        assert frozen_hash()==freeze
        assert custody()==c
        e.seal();timing=e.native_timing;e.close();e=None
        write(target/'result.json',dict(status='PASS_WITH_LIMITATIONS',rule_set_sha256=freeze,configuration=dict(name=key,order=order,chunk=chunk),
            metrics=metrics,hashes=hashes,measurements=budget.measurements,native_operation_timings=timing,
            timing_limitation='Applicability/field checks and predicate body timed separately; Result construction and persistence included only in combined native stage. RSS separable only by stage.',
            total_seconds=time.monotonic()-budget.start,peak_rss_mib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024,
            disk_state_bytes=(target/'state.sqlite').stat().st_size))
    except Exception as error:
        limited=isinstance(error,PerformanceLimit) or (e is not None and e._limited)
        if e is not None:
            e.db.set_progress_handler(None,0);e.db.rollback();e.db.execute("DELETE FROM execution_checkpoint WHERE key='final'");e.db.commit();e.close()
        import traceback
        write(target/'result.json',dict(status='PERFORMANCE_LIMIT' if limited else 'FAIL',stage=budget.stage,
            error_type=type(error).__name__,safe_stack=[dict(file=Path(f.filename).name,line=f.lineno) for f in traceback.extract_tb(error.__traceback__)]))
        raise SystemExit(2)


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--work',type=Path,default=ROOT/'data/lab_replay_work/phase11f_v1');ap.add_argument('--worker',choices='ABCD');ap.add_argument('--synthetic-only',action='store_true');a=ap.parse_args()
    if a.worker:worker(a.work,a.worker);return
    synthetic()
    if a.synthetic_only:return
    # Reuse the Phase-11E external resource supervisor unchanged, with this worker.
    namespace=dict(historical.supervise.__globals__);namespace['__file__']=__file__
    supervise=FunctionType(historical.supervise.__code__,namespace,'supervise_native',historical.supervise.__defaults__)
    supervise(a.work)

if __name__=='__main__':main()
