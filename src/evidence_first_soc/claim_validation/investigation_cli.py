import json
from .pipeline import investigate
from evidence_first_soc.investigation.broker import EvidenceBroker
from evidence_first_soc.investigation.view import render, context_explain, disclosure


def add_commands(commands):
    case = commands.choices['case']
    subs = next(a for a in case._actions if hasattr(a, 'choices') and isinstance(a.choices, dict))
    subs.add_parser('investigate').add_argument('case_id')
    p = subs.add_parser('context-explain')
    p.add_argument('case_id'); p.add_argument('event_id')
    p = subs.add_parser('disclose')
    p.add_argument('case_id'); p.add_argument('--level', type=int, choices=range(6), required=True)
    p.add_argument('--event-id'); p.add_argument('--allow-raw', action='store_true')
    p = subs.add_parser('retrieve')
    p.add_argument('case_id'); p.add_argument('kind', choices=['event_id', 'entity_id', 'edge_id', 'raw_record_id', 'provenance'])
    p.add_argument('reference', help='ID or complete provenance JSON')
    p.add_argument('--level', type=int, choices=[3, 4, 5], default=4)
    p.add_argument('--allow-raw', action='store_true')


def dispatch(args, store):
    from evidence_first_soc.temporal_graph.artifacts import load, verify
    from evidence_first_soc.temporal_graph.cases import replay
    graph, journal = load(store)
    verify(store, graph, journal)
    cases, all_hs = replay(journal)
    if args.case_id not in cases:
        raise ValueError('case not found in snapshot')
    case = cases[args.case_id]
    hs = tuple(sorted((h for h in all_hs.values() if h.case_id == case.case_id and h.case_revision == case.case_revision), key=lambda h: h.hypothesis_id))
    envelope, suggestions, claims, validation = investigate(graph, case, hs, store)
    # Content-addressed immutable derived artifact is bound to graph, case revision, policy and code.
    from evidence_first_soc.model_eval.packet import canonical
    path = store.root / 'investigations' / (envelope.context_envelope_id + '.json')
    path.parent.mkdir(parents=True, exist_ok=True)
    store.immutable_write(path, canonical(dict(envelope=envelope.model_dump(mode='json'),
        next_evidence=[s.model_dump(mode='json') for s in suggestions], claims=claims.model_dump(mode='json'), validation=validation)))
    broker = EvidenceBroker(graph, case, envelope, store, raw_permitted=getattr(args, 'allow_raw', False))
    if args.case_command == 'investigate':
        print(render(graph, case, hs, envelope, suggestions), end='')
        return 0
    if args.case_command == 'context-explain':
        result = context_explain(case, envelope, args.event_id)
    elif args.case_command == 'retrieve':
        ref = json.loads(args.reference) if args.kind == 'provenance' else args.reference
        result = broker.retrieve(args.kind, ref, level=args.level).model_dump(mode='json')
    else:
        result = disclosure(args.level, graph, case, hs, envelope, suggestions, broker, args.event_id)
    print(json.dumps(result, sort_keys=True, ensure_ascii=True, indent=2))
    return 0
