"""Immutable routing bundles contain normalized inputs and exact rule snapshots."""
from pathlib import Path
import json
import re
from .models import RoutingRun
from .sigma import load_rules
from .engine import route
from .cases import build_candidate_cases
from evidence_first_soc.provenance import digest


def read_events(path):
    from evidence_first_soc.ir import Event
    path = Path(path)
    paths = sorted(path.glob('*.json')) if path.is_dir() else [path]
    result = []
    for item in paths:
        if item.suffix == '.jsonl':
            values = [json.loads(line) for line in item.read_text().splitlines() if line.strip()]
        else:
            value = json.loads(item.read_text())
            values = value if isinstance(value,list) else [value]
        result.extend(Event.model_validate(v) for v in values)
    return result


def save_run(run, rules_path, store):
    root = store.root / 'routing' / run.run_id
    (root / 'rules').mkdir(parents=True,exist_ok=True)
    source = Path(rules_path)
    for ref in run.rules:
        content = (source / ref.source_path if source.is_dir() else source).read_bytes()
        if digest(content) != ref.sha256:
            raise ValueError('rule changed during routing')
        target = root / 'rules' / ref.source_path
        target.parent.mkdir(parents=True,exist_ok=True)
        store.immutable_write(target,content)
    for case in build_candidate_cases(run):
        target = root / 'cases' / (case.case_id + '.json')
        target.parent.mkdir(parents=True,exist_ok=True)
        store.immutable_write(target,case.model_dump_json(indent=2).encode())
    manifest = root / 'manifest.json'
    store.immutable_write(manifest,run.model_dump_json(indent=2).encode())
    (store.root / 'candidates').mkdir(exist_ok=True)
    for candidate in run.candidates:
        store.immutable_write(store.root / 'candidates' / (candidate.candidate_id + '.json'),json.dumps({'run_id':run.run_id}).encode())
    return manifest


def replay(manifest, store):
    path = Path(manifest)
    expected = RoutingRun.model_validate_json(path.read_bytes())
    actual = route(expected.events,load_rules(path.parent / 'rules'),store,expected.policy,expected.history)
    if actual != expected:
        raise ValueError('routing replay mismatch: evidence, implementation, bindings, rules, policy or output changed')
    return actual


def find_candidate(candidate_id, store):
    if not re.fullmatch(r'candidate_[0-9a-f]{64}',candidate_id):
        raise ValueError('invalid candidate ID')
    index = json.loads((store.root / 'candidates' / (candidate_id + '.json')).read_bytes())
    if 'endpoint_route' in index:
        from evidence_first_soc.endpoint_v1.cli import replay as endpoint_replay
        from evidence_first_soc.endpoint_v1.routing import EndpointCandidate
        source, route_id = index.get('endpoint_source', ''), index['endpoint_route']
        if not re.fullmatch(r'endpoint_source_[0-9a-f]{64}', source) or not re.fullmatch(r'endpoint_route_[0-9a-f]{64}', route_id):
            raise ValueError('invalid endpoint candidate index')
        run = endpoint_replay(store.root / 'endpoint' / source / (route_id + '.json'))
        candidate = next((c for c in run['candidates'] if c['candidate_id'] == candidate_id), None)
        if candidate is None:
            raise ValueError('candidate missing from verified endpoint run')
        return EndpointCandidate.model_validate(candidate)
    run_id = index.get('run_id','')
    if not re.fullmatch(r'routing_[0-9a-f]{64}',run_id):
        raise ValueError('invalid run ID')
    run = replay(store.root / 'routing' / run_id / 'manifest.json',store)
    candidate = next((c for c in run.candidates if c.candidate_id == candidate_id),None)
    if candidate is None:
        raise ValueError('candidate missing from verified run')
    return candidate


def add_commands(commands):
    sub = commands.add_parser('rules')
    nested = sub.add_subparsers(dest='rules_command',required=True)
    from .sigma import DEFAULT_RULES
    for name in ('validate','list'):
        p = nested.add_parser(name)
        p.add_argument('path',type=Path,nargs='?',default=DEFAULT_RULES)
    sub = commands.add_parser('route')
    sub.add_argument('path',type=Path)
    sub.add_argument('--rules',type=Path,default=DEFAULT_RULES)
    sub.add_argument('--history',type=Path)
    sub.add_argument('--policy',type=Path)
    sub = commands.add_parser('replay-routing')
    sub.add_argument('manifest',type=Path)
    sub = commands.add_parser('candidate')
    nested = sub.add_subparsers(dest='candidate_command',required=True)
    for name in ('show','explain'):
        nested.add_parser(name).add_argument('candidate_id')


def dispatch(args,store):
    if args.command == 'rules':
        rules = load_rules(args.path)
        print(json.dumps([r.reference.model_dump(mode='json') for r in rules],indent=2))
        return int(any(r.reference.status != 'SUPPORTED' for r in rules))
    if args.command == 'route':
        from .models import RoutingPolicy
        policy = RoutingPolicy.model_validate_json(args.policy.read_bytes()) if args.policy else RoutingPolicy()
        run = route(read_events(args.path),load_rules(args.rules),store,policy,read_events(args.history) if args.history else [])
        manifest = save_run(run,args.rules,store)
        print(json.dumps({'manifest':str(manifest),'metrics':run.metrics,'candidate_ids':[c.candidate_id for c in run.candidates]}))
    elif args.command == 'replay-routing':
        run = replay(args.manifest,store)
        print(json.dumps({'run_id':run.run_id,'deterministic_replay_agreement':1.0,'metrics':run.metrics}))
    else:
        candidate = find_candidate(args.candidate_id,store)
        payload = candidate.model_dump(mode='json')
        if args.candidate_command == 'explain':
            payload = {k:payload[k] for k in ('candidate_id','routing_decision','routing_reasons','signal_components','rule_evaluations','uncertainty','provenance')}
        if hasattr(candidate, 'observed_operation'):
            payload.update({k:getattr(candidate, k).model_dump(mode='json') if k == 'observed_operation' else getattr(candidate, k) for k in ('observed_operation', 'outcome_claim', 'source_applicability')})
        print(json.dumps(payload,indent=2))
    return 0
