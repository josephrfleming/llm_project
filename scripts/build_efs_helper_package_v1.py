"""Build/verify only. No installer, privileged setup or native execution command."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).absolute().parent))
from efs_helper_package_v1.build import build
from efs_helper_package_v1.integrity import verify


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    b = commands.add_parser('build')
    b.add_argument('--source', type=Path, required=True)
    b.add_argument('--output', type=Path, required=True)
    v = commands.add_parser('verify')
    v.add_argument('--payload', type=Path, required=True)
    v.add_argument('--manifest', type=Path, required=True)
    v.add_argument('--identity', required=True)
    args = parser.parse_args()
    try:
        result = build(args.source, args.output) if args.command == 'build' else verify(args.payload, args.manifest, args.identity)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (ValueError, OSError) as error:
        print('STOPPED: ' + str(error), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
