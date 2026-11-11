"""Bounded fixture/history routing with exact raw replay verification."""
from collections import Counter
from itertools import combinations
from pathlib import Path
import json
from evidence_first_soc.ir import Event, Derivation
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.correlation import correlate
from evidence_first_soc.provenance import digest, stable_id
from .bindings import BINDING_VERSION, BINDINGS, read_field
from .models import Candidate, Component, Signal, RoutingPolicy, RoutingRun, RoutingState, EvaluationState
from .sigma import evaluate_batch, IMPLEMENTATION

ENGINE_VERSION = 'candidate-engine/2.0.0'

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()

# This source hash pins native derivations, severity bindings, and routing semantics.
ENGINE_HASH = digest(Path(__file__).read_bytes())


def make_signal(kind, value, events, weight, rule, count=None, population=None):
    ids = sorted(e.event_id for e in events)
    times = [e.timestamp for e in events if e.timestamp]
    sid = stable_id('signal', kind, value, *ids, str(weight), rule, ENGINE_HASH, str(count), str(population))
    return Signal(signal_id=sid, kind=kind, value=value, weight=weight, source_event_ids=ids,
        derivation_rule=rule, derivation_version=ENGINE_VERSION, derivation_sha256=ENGINE_HASH,
        time_start=min(times) if times else None, time_end=max(times) if times else None, count=count, population=population)


def native_temporal(events, policy):
    by_id = {e.event_id:e for e in events}
    result = []
    for edge in correlate(events, policy.window_seconds):
        if edge.relationship_type not in ('parent_process', 'process_network_connection'):
            continue
        a, b = by_id[edge.source_event], by_id[edge.target_event]
        if a.sensor != b.sensor or a.timestamp is None or b.timestamp is None:
            continue
        identities = [(a,'ProcessGuid'),(b,'ParentProcessGuid')] if edge.relationship_type == 'parent_process' else [(a,'ProcessGuid'),(b,'ProcessGuid')]
        if any(read_field(e,f)[0] != 'PRESENT' for e,f in identities):
            continue
        if 0 <= (b.timestamp-a.timestamp).total_seconds() <= policy.window_seconds:
            result.append(make_signal('relation_signal', edge.relationship_type, [a,b], policy.relation_weight,
                                      f'temporal.{edge.relationship_type}.window={policy.window_seconds}'))
    for a, b in combinations(events, 2):
        if a.sensor != b.sensor or a.timestamp is None or b.timestamp is None or abs((b.timestamp-a.timestamp).total_seconds()) > policy.window_seconds:
            continue
        shared = {(x.kind,x.key) for x in a.entities} & {(x.kind,x.key) for x in b.entities}
        if {a.event_type,b.event_type} == {'authentication','process_creation'}:
            auth, process = (a,b) if a.event_type == 'authentication' else (b,a)
            if auth.timestamp <= process.timestamp and {'host','user'} <= {k for k,_ in shared}:
                result.append(make_signal('relation_signal', 'authentication_then_process', [auth,process], policy.relation_weight,
                                          f'temporal.authentication_then_process.window={policy.window_seconds}'))
        if {a.event_type,b.event_type} == {'alert','network_connection'}:
            left, right = read_field(a,'DestinationIp'), read_field(b,'DestinationIp')
            if left[0] == right[0] == 'PRESENT' and left[1] == right[1]:
                result.append(make_signal('relation_signal', 'alert_matching_destination', [a,b], policy.relation_weight,
                                          f'temporal.alert_matching_destination.window={policy.window_seconds}'))
    for event in events:
        host = next((e.key for e in event.entities if e.kind == 'host'), None)
        image = read_field(event,'Image')
        if not host or image[0] != 'PRESENT' or not event.timestamp:
            continue
        members = [e for e in events if e.sensor == event.sensor and e.event_type == event.event_type and
                   any(x.kind == 'host' and x.key == host for x in e.entities) and read_field(e,'Image') == image and e.timestamp and
                   0 <= (event.timestamp-e.timestamp).total_seconds() <= policy.window_seconds]
        if len(members) >= policy.repeated_count:
            result.append(make_signal('relation_signal','repeated_executable',members,policy.relation_weight,
                                      f'temporal.repeated_executable.window={policy.window_seconds}.gte={policy.repeated_count}',len(members)))
    return sorted({s.signal_id:s for s in result}.values(), key=lambda s:s.signal_id)


RARITY_KEYS = {
    'executable_on_host': ('Image',),
    'destination_on_sensor': ('DestinationIp',),
    'parent_child_on_host': ('ParentImage','Image'),
    'user_on_host': ('User',),
    'destination_port_on_host': ('DestinationPort',),
}

def rarity(event, history, policy):
    result = []
    if event.timestamp is None:
        return result
    host = next((e.key for e in event.entities if e.kind == 'host'), None)
    for name, fields in RARITY_KEYS.items():
        values = [read_field(event,f) for f in fields]
        if any(state != 'PRESENT' for state,_ in values) or (name != 'destination_on_sensor' and host is None):
            continue
        population = []
        for prior in history:
            if prior.sensor != event.sensor or prior.event_type != event.event_type or prior.timestamp is None or prior.timestamp >= event.timestamp:
                continue
            if name != 'destination_on_sensor' and not any(x.kind == 'host' and x.key == host for x in prior.entities):
                continue
            if all(read_field(prior,f)[0] == 'PRESENT' for f in fields):
                population.append(prior)
        count = sum([read_field(p,f) for f in fields] == values for p in population)
        if len(population) < policy.minimum_history:
            level, weight = 'INSUFFICIENT_HISTORY', 0
        elif count <= policy.rare_max_count:
            level, weight = ('FIRST_SEEN' if count == 0 else 'RARE'), policy.rarity_weight
        else:
            level, weight = 'LOW', 0
        result.append(make_signal('rarity_signal',name + ':' + level,[event]+population,weight,
            f'rarity.{name}.min={policy.minimum_history}.max={policy.rare_max_count}',count,len(population)))
    return result


def sensor_severity(event, policy):
    """Phase-2 read-only raw extensions: Phase-1 normalization stays byte-identical."""
    if event.event_type != 'alert':
        return None, None
    section, key = ('alert','severity') if event.source == 'suricata' else ('rule','level') if event.source == 'wazuh' else (None,None)
    container = event.original_fields.get(section) if section else None
    if not isinstance(container, dict) or key not in container:
        return None, 'sensor severity unavailable'
    level = container[key]
    maximum = 3 if event.source == 'suricata' else 16
    if type(level) is not int or not 0 <= level <= maximum or (event.source == 'suricata' and level == 0):
        return None, 'sensor severity malformed'
    high = level == 1 if event.source == 'suricata' else level >= 12
    return make_signal('sensor_severity',f'{event.source}:/{section}/{key}={level}',[event],policy.severity_weight if high else 1,
                       'severity.raw-binding/1.0.0'), None


def route(events, rules, store, policy=None, history=()):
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
    temporal = native_temporal(events,policy)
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
        relationships = [s for s in temporal if event.event_id in s.source_event_ids]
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
    return RoutingRun(run_id=stable_id('routing',input_hash,policy_hash,snapshot,BINDING_VERSION,IMPLEMENTATION),implementation_version=ENGINE_VERSION,
        policy=policy,policy_sha256=policy_hash,binding_version=BINDING_VERSION,rules=[r.reference for r in rules],input_snapshot=input_hash,
        events=events,history=history,candidates=candidates,metrics=metrics)
