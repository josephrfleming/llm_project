"""Offline endpoint bundles, using the native adapter and raw replay validator."""
import hashlib
import json
from pathlib import Path
from typing import Literal

from pydantic import Field, TypeAdapter
from evidence_first_soc.ir import Typed
from evidence_first_soc.storage import Store
from .adapter import Scope, read_records, trace_raw, canonical, identity, strict_object
from .claims import evaluate_open_claim
from .views import ProcessIndex

VERSION = 'endpoint-cli/1.0.0'
LIMIT = 100 * 1024 * 1024


class Claim(Typed):
    predicate: Literal['OPEN_RETURNED_FD']
    record_id: str = Field(min_length=1)
    process_ref: str | None
    operation_id: str = Field(min_length=1)


def implementation():
    root = Path(__file__).parent
    return {name: hashlib.sha256((root / name).read_bytes()).hexdigest()
            for name in ('adapter.py', 'claims.py', 'views.py', 'cli.py')}


def snapshot(root, scope):
    path = root / 'source.jsonl'
    if path.stat().st_size > LIMIT:
        raise ValueError('endpoint source exceeds 100 MiB budget')
    index = ProcessIndex(':memory:')
    try:
        stats = index.ingest(read_records(path, scope))
        observations = [index.get(r[0]) for r in index.db.execute('select id from records order by id')]
        if not observations:
            raise ValueError('endpoint source must contain records')
        for observation in observations:
            trace_raw(observation, root)
        body = dict(kind='ENDPOINT_INPUT', version=VERSION, source='tracee',
                    scope=scope.model_dump(mode='json'), implementation=implementation(),
                    observations=[o.model_dump(mode='json') for o in observations],
                    snapshot=stats['snapshot'], routing='NOT_IMPLEMENTED_FOR_ENDPOINT',
                    alerts=[], response_actions=[])
        return dict(body, bundle_id=identity('endpoint_input', body))
    finally:
        index.close()


def evaluate(root, source, claims):
    from .adapter import Observation
    index = ProcessIndex(':memory:')
    try:
        index.ingest(Observation.model_validate(o) for o in source['observations'])
        results = [evaluate_open_claim(index, root, record_id=c.record_id,
                   process_ref=c.process_ref, operation_id=c.operation_id) for c in claims]
        body = dict(kind='ENDPOINT_CLAIMS', version=VERSION, input=source,
                    claims=[c.model_dump(mode='json') for c in claims], results=results,
                    routing='NOT_IMPLEMENTED_FOR_ENDPOINT', alerts=[], response_actions=[])
        return dict(body, bundle_id=identity('endpoint_claims', body))
    finally:
        index.close()


def read_claims(value):
    claims = TypeAdapter(list[Claim]).validate_python(value)
    if not 1 <= len(claims) <= 1000:
        raise ValueError('provide between 1 and 1000 explicit claims')
    return claims


def replay(manifest):
    """Reconstruct the entire bundle from bytes; never trust stored outcomes."""
    expected = strict_object(Path(manifest).read_bytes())
    kind = expected.get('kind')
    if kind not in ('ENDPOINT_INPUT', 'ENDPOINT_CLAIMS', 'ENDPOINT_ROUTING'):
        raise ValueError('unsupported endpoint bundle kind')
    source = expected if kind == 'ENDPOINT_INPUT' else expected.get('input', {})
    actual = snapshot(Path(manifest).parent, Scope.model_validate(source.get('scope')))
    if actual != source:
        raise ValueError('endpoint input replay mismatch')
    if kind == 'ENDPOINT_CLAIMS':
        actual = evaluate(Path(manifest).parent, actual, read_claims(expected.get('claims')))
    if kind == 'ENDPOINT_ROUTING':
        from .routing import route
        actual = route(Path(manifest).parent, actual, (Path(manifest).parent / (expected['bundle_id'] + '.rule.json')).read_bytes())
        for case in actual['cases']:
            if strict_object((Path(manifest).parent / (case['case_id'] + '.json')).read_bytes()) != case:
                raise ValueError('endpoint case replay mismatch')
    if actual != expected:
        raise ValueError('endpoint claim replay mismatch')
    return actual


def add_commands(commands):
    sub = commands.add_parser('endpoint', help='offline native Tracee claims and development alert routing; no response')
    nested = sub.add_subparsers(dest='endpoint_command', required=True)
    ingest = nested.add_parser('ingest', help='preserve native JSONL and normalize with explicit collection scope')
    ingest.add_argument('file', type=Path)
    ingest.add_argument('--source', choices=('tracee',), required=True)
    ingest.add_argument('--scope', type=Path, required=True, help='JSON endpoint Scope; no host defaults')
    claim = nested.add_parser('evaluate', help='evaluate explicit OPEN_RETURNED_FD claims; no Sigma rules')
    claim.add_argument('manifest', type=Path)
    claim.add_argument('--claims', type=Path, required=True, help='JSON array of predicate/record_id/process_ref/operation_id')
    routing = nested.add_parser('route', help='alert-only development absolute-path policy')
    routing.add_argument('manifest', type=Path)
    routing.add_argument('--rules', type=Path, required=True)
    nested.add_parser('replay', help='verify bytes and reproduce the complete bundle').add_argument('manifest', type=Path)


def dispatch(args, store):
    if args.endpoint_command == 'ingest':
        scope = Scope.model_validate(strict_object(args.scope.read_bytes()))
        with args.file.open('rb') as stream:
            raw = stream.read(LIMIT + 1)
        if not raw or len(raw) > LIMIT:
            raise ValueError('endpoint input must be nonempty and at most 100 MiB')
        key = identity('endpoint_source', scope.model_dump(mode='json'), hashlib.sha256(raw).hexdigest())
        root = store.root / 'endpoint' / key
        root.mkdir(parents=True, exist_ok=True)
        Store.immutable_write(root / 'source.jsonl', raw)
        result = snapshot(root, scope)
        manifest = root / 'manifest.json'
    elif args.endpoint_command == 'route':
        from .routing import route
        source = replay(args.manifest)
        if source['kind'] != 'ENDPOINT_INPUT':
            raise ValueError('route requires an endpoint input manifest')
        raw = args.rules.read_bytes()
        if len(raw) > 65536:
            raise ValueError('endpoint rule exceeds 64 KiB')
        result = route(args.manifest.parent, source, raw)
        manifest = args.manifest.parent / (result['bundle_id'] + '.json')
        Store.immutable_write(args.manifest.parent / (result['bundle_id'] + '.rule.json'), raw)
        for case in result['cases']:
            Store.immutable_write(args.manifest.parent / (case['case_id'] + '.json'), (canonical(case) + '\n').encode())
        (store.root / 'candidates').mkdir(parents=True, exist_ok=True)
        for candidate in result['candidates']:
            Store.immutable_write(store.root / 'candidates' / (candidate['candidate_id'] + '.json'),
                (canonical(dict(endpoint_source=args.manifest.parent.name, endpoint_route=result['bundle_id'])) + '\n').encode())
    elif args.endpoint_command == 'evaluate':
        source = replay(args.manifest)
        if source['kind'] != 'ENDPOINT_INPUT':
            raise ValueError('evaluate requires an endpoint input manifest')
        # A strict wrapper parser also rejects duplicate JSON keys in claim objects.
        claims = read_claims(strict_object(b'{"claims":' + args.claims.read_bytes() + b'}')['claims'])
        result = evaluate(args.manifest.parent, source, claims)
        manifest = args.manifest.parent / (result['bundle_id'] + '.json')
    else:
        result = replay(args.manifest)
        print(json.dumps(dict(manifest=str(args.manifest), verified=True, result=result), indent=2))
        return 0
    Store.immutable_write(manifest, (canonical(result) + '\n').encode())
    print(json.dumps(dict(manifest=str(manifest), result=result), indent=2))
    return 0
