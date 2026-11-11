"""Native rule integration as a subclass of the unmodified bounded executor."""
import hashlib
import json
from pathlib import Path
from time import perf_counter
from evidence_first_soc.bounded_history.executor import Executor,policy_binding
from evidence_first_soc.zeek_native.layer import Observation,canonical,digest
from .rules import load,evaluate,frozen_hash,VERSION,State

class DetectionExecutor(Executor):
    def __init__(self,*args,**kw):
        ruleset=frozen_hash()
        binding=digest(canonical(dict(base=policy_binding(),version=VERSION,rule_set=ruleset,
            code=digest(Path(__file__).read_bytes()),evaluator=digest(Path(__file__).with_name('rules.py').read_bytes()))).encode())
        if 'policy_hash' in kw:raise ValueError('native policy binding cannot be overridden')
        super().__init__(*args,policy_hash=binding,**kw)
        with self.budget.measure('native_contract_build'):
            self.native_rules=load();self.rule_set_hash=ruleset
        self.native_timing={}

    def route(self):
        super().route()
        with self.budget.measure('native_applicability_predicates'):
            self.db.executescript('''DROP TABLE IF EXISTS native_results; DROP TABLE IF EXISTS pre_native_routing;
                CREATE TABLE native_results(event TEXT,rule TEXT,applicability TEXT,predicate TEXT,body TEXT,PRIMARY KEY(event,rule));
                CREATE TABLE pre_native_routing AS SELECT * FROM routing;''')
            for rid,body in self.db.execute('SELECT r.id,r.body FROM records r JOIN inventory i ON i.id=r.id ORDER BY r.id'):
                self.budget.check();o=Observation.model_validate_json(body)
                for rule in self.native_rules:
                    result=evaluate(rule,o,diagnostics=self.native_timing)
                    self.db.execute('INSERT INTO native_results VALUES (?,?,?,?,?)',
                        (rid,result.rule_id,result.applicability.value,result.predicate,result.model_dump_json()))
            self.db.commit()
        with self.budget.measure('native_routing_integration'):
            for rid,state,priority,body in self.db.execute('SELECT * FROM pre_native_routing ORDER BY id'):
                self.budget.check();payload=json.loads(body);issues=list(payload['uncertainty']);matches=[]
                for rule,app,pred in self.db.execute('SELECT rule,applicability,predicate FROM native_results WHERE event=? ORDER BY rule',(rid,)):
                    if pred=='MATCH':matches.append(rule)
                    if app in (State.MISSING.value,State.UNSUPPORTED.value,State.MALFORMED.value) or pred=='MALFORMED_INPUT':
                        issues.append('native rule evidence: '+rule+':'+(pred if pred=='MALFORMED_INPUT' else app))
                # Existing rule-signal component is max(weight), not sum across matches.
                score=self.policy.rule_weight if matches else 0
                payload['components']['rule_signal']=max(payload['components']['rule_signal'],score)
                priority=sum(payload['components'].values())
                state='INSUFFICIENT_EVIDENCE' if issues else 'INVESTIGATE' if priority>=self.policy.investigate_threshold else 'RETAIN' if priority>0 else 'IGNORE'
                payload.update(uncertainty=sorted(set(issues)),native_rule_matches=matches,native_rule_set=self.rule_set_hash,
                    native_rule_signal_weight=score,native_version=VERSION)
                self.db.execute('UPDATE routing SET state=?,priority=?,body=? WHERE id=?',(state,priority,canonical(payload),rid))
                self.db.execute('UPDATE nodes SET body=? WHERE id=?',(canonical({'source_record_id':rid,'state':state}),payload['candidate']))
            self.checkpoint('NATIVE_ROUTING_COMPLETE')

    def hashes(self):
        output=super().hashes()
        for table,order in [('native_results','event,rule'),('pre_native_routing','id')]:
            h=hashlib.sha256()
            for row in self.db.execute(f'SELECT * FROM {table} ORDER BY {order}'):
                self.budget.check();h.update(canonical(row).encode()+b'\n')
            output[table]=h.hexdigest()
        return output
