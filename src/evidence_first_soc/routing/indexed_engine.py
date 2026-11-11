"""Phase-8 router: unchanged Phase-7 assembly with indexed temporal discovery.

Semantic IDs retain the frozen engine derivation. Only run implementation metadata
changes. The historical engine stays byte-identical and remains the replay path.
"""
from collections import Counter
from evidence_first_soc.ir import Event, Derivation
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.provenance import digest, stable_id
from .bindings import BINDING_VERSION, BINDINGS, read_field
from .models import Candidate, Component, RoutingPolicy, RoutingRun, RoutingState, EvaluationState
from .sigma import evaluate_batch, IMPLEMENTATION
from .engine import ENGINE_VERSION, ENGINE_HASH, canonical, make_signal, rarity, sensor_severity
from .indexed import native_temporal

def route(events, rules, store, policy=None, history=(), *, diagnostics=None):
    policy = policy or RoutingPolicy()
    policy = RoutingPolicy.model_validate(policy.model_dump())
    events = sorted([Event.model_validate(e.model_dump() if isinstance(e,Event) else e) for e in events],key=lambda e:e.event_id)
    history = sorted([Event.model_validate(e.model_dump() if isinstance(e,Event) else e) for e in history],key=lambda e:e.event_id)
    all_events = events + history
    if not events or len(all_events) > policy.max_events:
        raise ValueError('routing requires nonempty input within max_events (including history)')
    if len({e.event_id for e in all_events}) != len(all_events):
        raise ValueError('duplicate or overlapping input/history event IDs')
    if not rules or len({r.reference.ruleset_snapshot for r in rules}) != 1 or not rules[0].reference.ruleset_snapshot:
        raise ValueError('load one complete versioned ruleset')
    for event in all_events:
        ref = store.reference(event.raw_reference.raw_record_id)
        if ref != event.raw_reference or normalize(ref,store.read_raw(ref.raw_record_id)) != event:
            raise ValueError('routing event differs from raw replay')
    input_hash = digest(canonical({'events':[e.model_dump(mode='json') for e in events], 'history':[e.model_dump(mode='json') for e in history]}))
    policy_hash = digest(canonical({'policy':policy.model_dump(mode='json'),'engine':ENGINE_HASH}))
    snapshot = rules[0].reference.ruleset_snapshot
    evaluations = evaluate_batch(rules,events)
    temporal = native_temporal(events,policy,diagnostics)
    temporal_by_event = {}
    for signal in temporal:
        for eid in signal.source_event_ids:
            temporal_by_event.setdefault(eid, []).append(signal)
    by_id = {e.event_id:e for e in all_events}
    candidates = []
    for event in events:
        evs = sorted(evaluations[event.event_id],key=lambda e:e.rule.rule_id)
        matches = [e for e in evs if e.state == EvaluationState.MATCH]
        uncertainty = list(event.uncertainty)
        for ev in evs:
            if ev.state not in (EvaluationState.MATCH,EvaluationState.NO_MATCH):
                uncertainty.append(f'{ev.rule.rule_id}: {ev.state.value}: {ev.reason}; missing={ev.unavailable_fields}; malformed={ev.malformed_fields}')
        required = {'process_creation': ('Image','CommandLine','ParentImage','Computer'),
                    'network_connection': ('DestinationIp','DestinationPort'), 'authentication': ('User',),
                    'dns': ('QueryName',), 'file': ('TargetFilename',), 'alert': (), 'unknown': ()}
        for field in required[event.event_type]:
            if read_field(event,field)[0] == 'MISSING':
                uncertainty.append('required observation field missing: ' + field)
        # Validate all available mapped facts, even when no rule happens to consume them.
        for field in BINDINGS:
            if read_field(event,field)[0] == 'MALFORMED':
                uncertainty.append('malformed mapped field: ' + field)
        if event.timestamp is None:
            uncertainty.append('timestamp required for routing')
        if event.event_type == 'unknown' or event.parser_confidence < 1:
            uncertainty.append('unsupported or partial normalized observation')
        relationships = temporal_by_event.get(event.event_id, [])
        rarities = rarity(event,history,policy)
        signals = list(relationships) + rarities
        for match in matches:
            signals.append(make_signal('rule_signal',match.rule.rule_id,[by_id[i] for i in match.source_event_ids],policy.rule_weight,
                                       'sigma:' + match.rule.sha256))
        severity, severity_problem = sensor_severity(event,policy)
        if severity_problem:
            uncertainty.append(severity_problem)
        if severity:
            signals.append(severity)
        conflict = None
        if matches and any(s.value.endswith(':LOW') for s in rarities):
            conflict = 'Sigma MATCH with descriptive rarity LOW'
        elif severity and severity.weight == policy.severity_weight and not matches and not relationships:
            conflict = 'high sensor severity with weak deterministic context'
        elif not matches and relationships and all(e.state == EvaluationState.NO_MATCH for e in evs):
            conflict = 'no rule match with temporal relationship signal'
        if conflict:
            signals.append(make_signal('disagreement_signal',conflict,[event],policy.disagreement_weight,'disagreement.explicit-conflict'))
        signals.append(make_signal('evidence_quality','PARTIAL' if uncertainty else 'COMPLETE',[event],0,'quality.required-evidence'))
        signals = sorted(signals,key=lambda s:s.signal_id)
        components = [Component(name=kind,score=max((s.weight for s in signals if s.kind == kind),default=0),
            signal_ids=[s.signal_id for s in signals if s.kind == kind]) for kind in
            ('rule_signal','sensor_severity','rarity_signal','relation_signal','evidence_quality','disagreement_signal')]
        priority = sum(c.score for c in components)
        if uncertainty:
            decision = RoutingState.INSUFFICIENT_EVIDENCE
            reason = 'required evidence incomplete; positive signals retained'
        elif priority >= policy.investigate_threshold:
            decision = RoutingState.INVESTIGATE
            reason = f'priority {priority} >= investigation threshold {policy.investigate_threshold}'
        elif priority > 0:
            decision = RoutingState.RETAIN
            reason = f'priority {priority} below investigation threshold {policy.investigate_threshold}'
        else:
            decision = RoutingState.IGNORE
            reason = 'no weighted signals with required observation fields available'
        reasons = [reason] + [f'{c.name}={c.score}' for c in components]
        if conflict: reasons.append(conflict)
        reasons.extend(sorted(set(uncertainty)))
        support = sorted({event.event_id} | {i for s in signals for i in s.source_event_ids} | {i for ev in evs for i in ev.source_event_ids})
        cid = stable_id('candidate',event.event_id,input_hash,policy_hash,snapshot,BINDING_VERSION,IMPLEMENTATION)
        created = max(by_id[i].raw_reference.ingest_timestamp for i in support)
        candidates.append(Candidate(candidate_id=cid,source_event_ids=support,
            related_entity_ids=sorted({x.key for i in support for x in by_id[i].entities}),signal_components=components,signals=signals,
            deterministic_rule_matches=relationships,sigma_matches=matches,rule_evaluations=evs,temporal_relationships=relationships,rarity_signals=rarities,
            routing_decision=decision,routing_reasons=reasons,priority=priority,evidence_quality='PARTIAL' if uncertainty else 'COMPLETE',
            uncertainty=sorted(set(uncertainty)),provenance=[by_id[i].raw_reference for i in support],
            derivation=Derivation(source_event_ids=support,transformation=ENGINE_VERSION,version=ENGINE_VERSION,output_id=cid,timestamp=created),
            policy_version=policy.version,policy_sha256=policy_hash,ruleset_snapshot=snapshot,binding_version=BINDING_VERSION,input_snapshot=input_hash,created_at=created))
    counts = Counter(c.routing_decision.value for c in candidates)
    missing = Counter(f for evs in evaluations.values() for ev in evs for f in ev.unavailable_fields)
    metrics = {'source_events':len(events),'history_events':len(history),'candidate_count':len(candidates),'candidates_per_source_event':len(candidates)/len(events),
        'rule_matches':sum(len(c.sigma_matches) for c in candidates),
        'indeterminate_evaluations':sum(ev.state == EvaluationState.INDETERMINATE_MISSING_FIELD for evs in evaluations.values() for ev in evs),
        'malformed_evaluations':sum(ev.state == EvaluationState.MALFORMED_INPUT for evs in evaluations.values() for ev in evs),
        'unsupported_evaluations':sum(ev.state == EvaluationState.UNSUPPORTED_RULE for evs in evaluations.values() for ev in evs),
        'missing_field_frequency':dict(sorted(missing.items())), 'routing_state_counts':{s.value:counts[s.value] for s in RoutingState},
        'provenance_completeness':1.0}
    return RoutingRun(run_id=stable_id('routing',input_hash,policy_hash,snapshot,BINDING_VERSION,IMPLEMENTATION),implementation_version='INDEXED_V1',
        policy=policy,policy_sha256=policy_hash,binding_version=BINDING_VERSION,rules=[r.reference for r in rules],input_snapshot=input_hash,
        events=events,history=history,candidates=candidates,metrics=metrics)
