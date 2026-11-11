"""Bounded offline analysis of only the closed Phase12E session. No network or sudo."""
import hashlib
import json
import os
from pathlib import Path
import signal
import sys
from scripts.phase12e import protocol as p
from evidence_first_soc.campaign_execution.audit import attribute
from evidence_first_soc.campaign_preflight.protocol import classify
from evidence_first_soc.zeek_native.layer import Scope, read_records, trace_raw, strict_object
from evidence_first_soc.zeek_detection.executor import DetectionExecutor
from evidence_first_soc.bounded_history.executor import Budget


def verify_ground_truth(session, state, protocol_hash):
    seal = p.read(session/'journal/seal.json')
    if p.filehash(session/'journal/actions.jsonl') != seal['journal_sha256'] or seal['journal_sha256'] != state['closed_journal_sha256']:
        raise ValueError('Journal not sealed')
    planned = p.originals()
    lookup = {r['TRIAL_ID']:r for r in planned + [p.replacement(r) for r in planned]}
    commands = p.read(session/'resolved_commands.json')['actions']
    prior = '0'*64
    entries = []
    for line in (session/'journal/actions.jsonl').read_bytes().splitlines():
        row = strict_object(line); e = row['payload']; trial = lookup[e['TRIAL_ID']]
        if (row['sha256']!=p.sha(e) or e['previous_entry_sha256']!=prior or
            e['campaign_id']!=p.CAMPAIGN or e['capture_session_id']!=p.SESSION or
            e['protocol_hash']!=protocol_hash or e['condition']!=trial['planned_label'] or
            e['client_source_port']!=trial['client_source_port'] or e['RULE_ID']!=trial['rule_id'][-3:]):
            raise ValueError('Ground truth binding mismatch')
        prior = row['sha256']
        argv = p.client_argv(session, trial)
        if e['command_sha256']!=p.sha(argv) or commands[e['TRIAL_ID']]!=argv:
            raise ValueError('Command changed')
        for side in ('client','server'):
            name = e['TRIAL_ID']+'.'+side+'.txt'
            if p.filehash(session/'journal'/name)!=e[side+'_receipt_sha256'] or seal['receipt_hashes'][name]!=e[side+'_receipt_sha256']:
                raise ValueError('Receipt changed')
        receipt, status = p.receipt_status(trial,e['receipt']['exit_code'],
            (session/'journal'/(e['TRIAL_ID']+'.server.txt')).read_bytes(),
            e['start_epoch'],e['end_epoch'],e['start_monotonic_ns'],e['end_monotonic_ns'])
        if receipt!=e['receipt'] or status!=e['ACTION_STATUS'] or e['is_replacement']!=trial['is_replacement']:
            raise ValueError('Mechanical label differs from independent receipts')
        entries.append(e)
    p.validate_schedule(entries, complete=state['status']=='PRIMARY_SCHEDULE_COMPLETE')
    if len(entries)!=seal['entries']:
        raise ValueError('Seal entry count differs')
    return entries


def verify_custody(paths, protocol_hash, budget):
    c = p.read(paths['runtime_relative_path']/'researcher_custody.json')
    if (c['protocol_hash']!=protocol_hash or c['session_id']!=p.SESSION or c['campaign_id']!=p.CAMPAIGN or
        c['AUTHORITATIVE_HASH_FAILURES']!=0 or c['REPLAY_COPY_HASH_MISMATCHES']!=0 or
        c['source_analysis_executed'] is not False or c['authoritative']!=c['authoritative_after']):
        raise ValueError('Custody incomplete or mismatched')
    indexed = {e['path']:e for e in c['authoritative']}
    replay = paths['replay_relative_path']; session = paths['session_relative_path']
    allowed = {Path(e['path']).name for e in c['replay']}
    if not allowed <= set(p.FILES) or 'capture.pcap' not in allowed or {x.name for x in replay.iterdir()}!=allowed:
        raise ValueError('Replay inventory not authorized')
    for e in c['replay']:
        budget.check()
        target = replay/Path(e['path']).name; p.no_symlinks(target)
        if str(target.relative_to(p.ROOT))!=e['path']:
            raise ValueError('Replay path mismatch')
        original = indexed[str((session/'zeek'/target.name).relative_to(p.ROOT))]
        if target.stat().st_size!=e['bytes'] or e['bytes']!=original['bytes'] or p.filehash(target)!=e['SHA256'] or e['SHA256']!=original['SHA256']:
            raise ValueError('Replay size/hash mismatch')
    # Rehash only accessible non-telemetry files. Do not request privileged duplication.
    for entry in c['authoritative']:
        path = p.ROOT/entry['path']; p.no_symlinks(path)
        if not path.is_relative_to(session):
            raise ValueError('Authoritative path outside reservation')
        if path.parent!=session/'zeek' and p.filehash(path)!=entry['SHA256']:
            raise ValueError('Closed action evidence changed')
    if list(replay.rglob('*.pem')):
        raise ValueError('Private key/certificate in replay')
    return c, indexed


def summary(rows, planned=40, *, kind="originals"):
    evaluable = sum(r['classification']['evaluable'] for r in rows)
    concordant = sum(r['classification']['concordant'] for r in rows)
    return dict(population=kind, planned_actions=40 if kind=="originals" else len(rows), reserved_action_slots=planned,
        completed_trial_chains=sum(r["complete_chain"] for r in rows),
        concordant_completed_trial_chains=sum(r["complete_chain"] and r["classification"]["concordant"] for r in rows),
        sealed_executed_actions=sum(r['MECHANICAL_ACTION_STATUS']!='NOT_EXECUTED' for r in rows),
        mechanically_valid_actions=sum(r['MECHANICAL_ACTION_STATUS'] in ('POSITIVE_CONDITION_PERFORMED','NEGATIVE_TWIN_PERFORMED') for r in rows),
        source_attributable_actions=sum(r['SOURCE_ATTRIBUTION_STATUS']=='ATTRIBUTED' for r in rows),
        evaluable_actions=evaluable, concordant=concordant,
        RULE_EXPECTATION_CONCORDANCE=concordant/evaluable if evaluable else None,
        concordant_completed_original_trial_chains=sum(r['complete_chain'] and r['classification']['concordant'] for r in rows if not r['is_replacement']),
        original_trial_denominator=40,
        per_family_condition={family:{label:summary_group([r for r in rows if r['RULE_ID']==family and r['PLANNED_CONDITION']==label])
            for label in ('POSITIVE','NEGATIVE')} for family in p.FAMILIES})


def summary_group(rows):
    return dict(rows=len(rows),evaluable=sum(r['classification']['evaluable'] for r in rows),
        concordant=sum(r['classification']['concordant'] for r in rows),
        mechanically_valid=sum(r['MECHANICAL_ACTION_STATUS'] in ('POSITIVE_CONDITION_PERFORMED','NEGATIVE_TWIN_PERFORMED') for r in rows),
        outcomes=[dict(TRIAL_ID=r['TRIAL_ID'],outcome=r['classification']['outcome']) for r in rows])


def analyze(protocol_hash, paths, budget, output):
    session, replay = paths['session_relative_path'], paths['replay_relative_path']
    custody, indexed = verify_custody(paths, protocol_hash, budget)
    state = p.read(session/'collection_state.json')
    if state['capture_exit_status']!=0 or not state['owned_services_closed']:
        raise ValueError('Actual closure not confirmed')
    entries = verify_ground_truth(session, state, protocol_hash)  # Before joining sensor output.
    p.write_new(output/'ground_truth_verification.json', dict(journal_sha256=custody['journal_sha256'],
        sealed_entries=len(entries),executed_original_actions=state['executed_original_actions'],
        executed_original_denominator=40, executed_replacements=state['replacements'],
        unsealed_executed_actions=state['CAMPAIGN_TRIALS_EXECUTED']-len(entries)))
    validation=[]
    for path in sorted(replay.glob('*.log')):
        total=valid=0;malformed=[]
        with path.open('rb') as f:
            for total,line in enumerate(f,1):
                budget.check()
                try:strict_object(line);valid+=1
                except (ValueError,UnicodeError):malformed.append(total)
        validation.append(dict(file=path.name,records=total,valid_objects=valid,malformed_lines=malformed))
    p.write_new(output/'json_validation.json',dict(files=validation,pcap_excluded=True))
    if any(v['malformed_lines'] for v in validation):
        raise ValueError('Malformed JSON reported; no success fraction produced')
    sources={q.name:p.filehash(q) for q in sorted(replay.glob('*.log'))}
    # One bounded on-disk inventory; every partition streams the same normalized records.
    base=DetectionExecutor(output/'natural100.sqlite',sources=sources,budget=budget)
    try:
        def normalized():
            for path in sorted(replay.glob('*.log')):
                for o in read_records(path,Scope(sensor='phase12a-lab',capture=p.SESSION)):
                    budget.check();yield o
        base.ingest(normalized(),100)
        hashes=[base.execute()];base.seal()
        for name,chunk,order in [('natural250',250,'rowid'),('reverse500',500,'rowid DESC'),
                                  ('interleaved1000',1000,'rowid % 2, rowid')]:
            executor=DetectionExecutor(output/(name+'.sqlite'),sources=sources,budget=budget)
            try:
                from evidence_first_soc.zeek_native.layer import Observation
                executor.ingest((Observation.model_validate_json(body) for (body,) in base.db.execute('SELECT body FROM records ORDER BY '+order)),chunk)
                hashes.append(executor.execute());executor.seal()
            finally:executor.close()
        partition_equivalence=all(h==hashes[0] for h in hashes)
        p.write_new(output/'partition_equivalence.json',dict(equivalent=partition_equivalence,hashes=hashes,
            configurations=['natural/100','natural/250','reverse/500','interleaved/1000']))
        requirements={r['rule_id'][-3:]:r for r in p.read(p.OLD/'source_visibility_requirements.json')['rules']}
        from evidence_first_soc.zeek_native.layer import Observation
        def observations():
            for (body,) in base.db.execute('SELECT body FROM records ORDER BY id'):
                budget.check();yield Observation.model_validate_json(body)
        attributed={e['TRIAL_ID']:attribute(dict(e,family=requirements[e['RULE_ID']]['family'],
            owned_source='127.0.0.1',owned_destination='127.0.0.1'),observations()) for e in entries}
        owners={}
        for tid,found in attributed.items():
            for o in found:owners.setdefault(o.source_record_id,[]).append(tid)
        entry_map={e['TRIAL_ID']:e for e in entries};rows=[]
        trials=p.originals()+[p.replacement(r) for r in p.originals() if r['replacement_id'] in entry_map]
        for trial in trials:
            budget.check();tid=trial['TRIAL_ID'];rule=trial['rule_id'][-3:];e=entry_map.get(tid)
            found=attributed.get(tid,[]);unique=all(len(owners[o.source_record_id])==1 for o in found)
            fields=bool(found) and all(all(f in o.original_fields and o.original_fields[f] is not None for f in requirements[rule]['required_fields']) for o in found)
            valid=e is not None and e['ACTION_STATUS'] in ('POSITIVE_CONDITION_PERFORMED','NEGATIVE_TWIN_PERFORMED')
            predicates=[];links=[]
            if valid and unique:
                for o in found:
                    raw=trace_raw(o,replay)
                    auth=indexed[str((session/'zeek'/o.raw.source_file).relative_to(p.ROOT))]
                    if o.raw.file_sha256!=auth['SHA256']:raise ValueError('Raw authoritative binding differs')
                    rr=base.db.execute('SELECT body FROM native_results WHERE event=? AND rule=?',(o.source_record_id,trial['rule_id'])).fetchone()
                    result=json.loads(rr[0]) if rr else None
                    predicates.append(result['predicate'] if result and result['predicate_evaluated'] else None)
                    links.append(dict(raw_locator=o.raw.model_dump(mode='json'),raw_sha256=hashlib.sha256(raw).hexdigest(),
                        authoritative_sha256=auth['SHA256'],normalized_sha256=p.sha(o.model_dump(mode='json')),
                        applicability_predicate=result,routing=base.db.execute('SELECT state,priority FROM routing WHERE id=?',(o.source_record_id,)).fetchone(),
                        case_membership=base.db.execute('SELECT root FROM membership WHERE event=?',(o.source_record_id,)).fetchone()))
            classification=classify(dict(action_label=e['ACTION_STATUS']),dict(source_present=bool(found),custody_valid=True,
                unambiguous=unique,required_source_fields_present=fields,predicate_results=predicates)) if e else dict(outcome='NOT_EXECUTED_OR_UNSEALED',evaluable=False,concordant=False)
            rows.append(dict(TRIAL_ID=tid,RULE_ID=rule,is_replacement=trial['is_replacement'],
                PLANNED_CONDITION=trial['planned_label'],MECHANICAL_ACTION_STATUS=e['ACTION_STATUS'] if e else 'NOT_EXECUTED',
                SOURCE_ATTRIBUTION_STATUS='AMBIGUOUS' if not unique else 'ATTRIBUTED' if found else 'ABSENT' if e else 'NOT_EVALUATED',
                attributed_count=len(found),REQUIRED_FIELD_STATUS='PRESENT' if fields else 'ABSENT' if found else 'NOT_EVALUATED',
                PREDICATE_RESULT=predicates,classification=classification,links=links,
                journal_entry_sha256=p.sha(e) if e else None,journal_sha256=custody['journal_sha256'],
                complete_chain=bool(valid and unique and fields and links and all(v in ('MATCH','NO_MATCH') for v in predicates))))
        original=[r for r in rows if not r['is_replacement']];replacement=[r for r in rows if r['is_replacement']]
        metrics=summary(original)
        passed=state['status']=='PRIMARY_SCHEDULE_COMPLETE' and metrics['concordant_completed_original_trial_chains']==40 and partition_equivalence
        budget.check()  # Do not publish success before the shared resource check.
        p.write_new(output/'result.json',dict(status='PASS' if passed else 'FAIL_OR_LIMITED',campaign_id=p.CAMPAIGN,
            session_id=p.SESSION,protocol_hash=protocol_hash,originals=metrics,replacements=summary(replacement,40,kind='replacements'),
            combined=summary(rows,80,kind='combined'),executed_original_actions=state['executed_original_actions'],
            executed_original_denominator=40,executed_replacements=state['replacements'],
            rows=rows,partition_equivalence=partition_equivalence,
            unmatched_background_observations=base.db.execute('SELECT count(*) FROM records').fetchone()[0]-len(owners),
            DETECTION_EFFICACY='NOT_EVALUATED',PRODUCTION_DETECTION_VALIDITY='NOT_ESTABLISHED'))
    finally:base.close()


def main():
    if len(sys.argv)!=3 or sys.argv[1]!='--closed-session' or os.geteuid()==0:
        raise SystemExit('Unprivileged offline mode requires the frozen authorized hash')
    protocol_hash=p.verify(sys.argv[2]);paths=p.reservation(must_be_absent=False)
    if not (paths['runtime_relative_path']/'researcher_custody.json').is_file():
        raise SystemExit('Completed custody required; no output created')
    os.umask(0o077)
    output=paths['runtime_relative_path']/'analysis-v1';output.mkdir(mode=0o700,exist_ok=False)
    budget=Budget(rss_mib=2048,wall_seconds=1200)
    def timeout(*_):raise TimeoutError('Offline 1200-second bound')
    signal.signal(signal.SIGALRM,timeout);signal.alarm(1200)
    try:
        analyze(protocol_hash,paths,budget,output)
    except BaseException as exc:
        p.write_new(output/'analysis_failure.json',dict(status='ANALYSIS_FAILED_NO_SUCCESS_CLAIM',stage=budget.stage,error=type(exc).__name__))
        raise
    finally:
        signal.alarm(0)
        p.write_new(output/'performance.json',dict(stages=budget.measurements,peak_rss_mib=budget.current_peak,
            rss_limit_mib=2048,wall_limit_seconds=1200,capture_duration_included=False))


if __name__=='__main__':main()
