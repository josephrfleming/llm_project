#!/usr/bin/env python3
"""Offline-only command line. There is deliberately no live/authorize command."""
import argparse
import json
from pathlib import Path
import sys
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    rehearsal = commands.add_parser('rehearse', help='run twelve authored HTTP fixtures locally')
    rehearsal.add_argument('--output', type=Path, required=True)
    https = commands.add_parser('rehearse-https', help='exercise the HTTPS supervisor with authored local pipes')
    https.add_argument('--output', type=Path, required=True)
    review = commands.add_parser('inspect', help='validate a local run without executing tools')
    review.add_argument('--run', type=Path, required=True)
    review.add_argument('--manifest-sha256', required=True)
    export = commands.add_parser('export-review', help='write a sanitized review of a pinned local run')
    export.add_argument('--run', type=Path, required=True)
    export.add_argument('--manifest-sha256', required=True)
    export.add_argument('--output', type=Path, required=True)
    observations = commands.add_parser('export-observations', help='export provenance and accounting with unchanged measurements')
    observations.add_argument('--run', type=Path, required=True)
    observations.add_argument('--manifest-sha256', required=True)
    observations.add_argument('--output', type=Path, required=True)
    commands.add_parser('policy', help='display disabled prospective policy')
    verifier = commands.add_parser('verify', help='run offline bridge tests')
    verifier.add_argument('--output', type=Path, help='fresh scratch directory for source-bound evidence')
    args = parser.parse_args()
    from efs_bridge import engine, fixtures, wire, accounting
    if args.command == 'rehearse':
        cells, exchanges = fixtures.smoke()
        result = engine.run(cells, wire.LiteralHTTPTransport(exchanges), args.output)
    elif args.command == 'rehearse-https':
        from efs_bridge.transport_replay import smoke_transport
        cells, transport = smoke_transport()
        result = engine.run(cells, transport, args.output)
    elif args.command == 'inspect':
        result = engine.public_report(engine.inspect(args.run, args.manifest_sha256))
    elif args.command == 'export-review':
        result = engine.export_review(args.run, args.manifest_sha256, args.output)
    elif args.command == 'export-observations':
        result = engine.export_observations(args.run, args.manifest_sha256, args.output)
    elif args.command == 'policy':
        result = accounting.default_policy()
    else:
        if args.output is not None:
            from efs_bridge.verify import verify
            return verify(args.output)
        import unittest
        suite = unittest.defaultTestLoader.discover(str(ROOT / 'bridge_tests'), top_level_dir=str(ROOT))
        tested = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if tested.wasSuccessful() and not tested.skipped and not tested.expectedFailures else 1
    print(json.dumps(result, sort_keys=True, indent=2, ensure_ascii=True))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError) as exc:
        print(json.dumps({'error': type(exc).__name__, 'code': str(exc),
                          'live_execution_enabled': False}), file=sys.stderr)
        raise SystemExit(2)
