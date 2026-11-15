#!/usr/bin/env python3
"""Offline candidate: verify, simulate, inspect, replay and contract. No live command."""
import argparse
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parent
BASELINE = ROOT.parent / 'frozen'
sys.path[:0] = [str(ROOT), str(BASELINE), str(BASELINE / 'parent_v2')]
from efs_integration.common import require, load_json, json_bytes
from efs_runner.integrity import baseline_pin

def main():
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, 'USE_I_B_WITHOUT_OPTIMIZATION')
    # Defense in depth. Subprocesses are needed only by the bounded crash tests.
    def guard(event, args):
        if event.startswith('socket.'):
            raise ValueError('OFFLINE_NETWORK_BLOCKED')
    sys.addaudithook(guard)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('verify'); p.add_argument('--output', required=True)
    p = sub.add_parser('simulate'); p.add_argument('--fixture', required=True); p.add_argument('--output', required=True)
    for name in ('inspect', 'replay'):
        p = sub.add_parser(name); p.add_argument('--run-directory', required=True)
        p.add_argument('--expected-manifest-sha256', required=True); p.add_argument('--output', required=True)
    p = sub.add_parser('contract'); p.add_argument('--question', required=True, choices=('invocation','write','corroboration','carrier_literal'))
    args = parser.parse_args()
    baseline_pin()
    if args.command == 'verify':
        from efs_runner.verify import verify
        return verify(args.output)
    if args.command == 'simulate':
        from efs_runner.runner import run
        from efs_runner.wire import SyntheticTransport
        import base64
        fixture = Path(args.fixture)
        require(fixture.is_absolute() and fixture.is_relative_to(ROOT / 'fixtures') and '..' not in fixture.parts and
                not any(p.is_symlink() for p in (fixture,*fixture.parents)) and fixture.suffix == '.json' and
                fixture.stat().st_nlink == 1, 'AUTHORED_FIXTURE_REQUIRED')
        from efs_answer_v2.common import read_bytes
        value = load_json(read_bytes(fixture,1024*1024))
        require(set(value) == {'scenario','response_bodies_base64'}, 'FIXTURE_KEYS')
        result = run(value['scenario'], SyntheticTransport([base64.b64decode(x, validate=True) if x is not None else None for x in value['response_bodies_base64']]), args.output)
    elif args.command in ('inspect','replay'):
        from efs_runner.review import export_review
        result = export_review(args.run_directory, args.expected_manifest_sha256, args.output)
    else:
        from efs_integration.contract import finding_schema, tools
        from efs_answer_v2.contract import public_contract
        result = {'task_contract': public_contract(args.question), 'tools': tools(args.question),
                  'finding_schema': finding_schema(args.question), 'live_enabled': False}
    print(json_bytes(result).decode('ascii'))
    return 0

if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        print('CANDIDATE_STOPPED:', type(exc).__name__, file=sys.stderr)
        raise SystemExit(2)
