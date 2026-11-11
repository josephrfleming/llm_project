"""Versioned applicability-only adapter around frozen INDEXED_V1 assembly.

NOT_APPLICABLE is removed from scoring input, not recast as a predicate NO_MATCH.
Empty evaluations produce the existing vacuous all-NO_MATCH disagreement behavior;
that inherited behavior is explicitly documented, never a detector improvement.
"""
from types import FunctionType
from pathlib import Path
from evidence_first_soc.routing import indexed_engine as legacy
from evidence_first_soc.routing.models import Evaluation
from evidence_first_soc.zeek_native.layer import digest,canonical
from .rules import evaluate_batch,contracts,State

VERSION='source-aware-routing/1.0.0'

def route(events,rules,store,*,native=None,policy=None,history=()):
    cs=contracts(rules); typed={}
    contract_hash=digest(canonical({k:v.model_dump(mode='json') for k,v in cs.items()}).encode())
    def evaluator(rs,es):
        typed.update(evaluate_batch(rs,es,native=native,contract_index=cs))
        refs={r.reference.rule_id:r.reference for r in rs}
        projected={eid:[] for eid in typed}
        for eid,results in typed.items():
            for a in results:
                if a.applicability in (State.LOGSOURCE,State.EVENT_TYPE,State.SENSOR): continue
                state={State.MISSING:'INDETERMINATE_MISSING_FIELD',State.UNSUPPORTED:'UNSUPPORTED_RULE',State.MALFORMED:'UNSUPPORTED_RULE'}.get(a.applicability,a.predicate_state)
                if a.malformed_fields: state='MALFORMED_INPUT'
                projected[eid].append(Evaluation(rule=refs[a.rule_id],state=state,
                    source_event_ids=list(a.evidence_ids or (eid,)),required_fields=list(cs[a.rule_id].required_fields),
                    unavailable_fields=list(a.missing_fields),malformed_fields=list(a.malformed_fields),reason=a.reason))
        return projected
    # Isolated function namespace: no monkeypatching or changes to historical modules.
    ns=dict(legacy.route.__globals__)
    code_hash=digest(b''.join(p.read_bytes() for p in sorted(Path(__file__).parent.glob('*.py'))))
    ns.update(evaluate_batch=evaluator,IMPLEMENTATION=VERSION+':'+contract_hash+':'+code_hash,ENGINE_VERSION=VERSION)
    fn=FunctionType(legacy.route.__code__,ns,'source_aware_route',legacy.route.__defaults__)
    fn.__kwdefaults__=legacy.route.__kwdefaults__
    run=fn(events,rules,store,policy=policy,history=history)
    return run.model_copy(update={'implementation_version':VERSION}),typed
