#!/usr/bin/env python3
"""Prepare/preflight/verify an EFS v3 snapshot. Never dispatch live providers."""

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from efs_development_v3.common import PreflightError
from efs_development_v3.prepare import prepare, preflight
from efs_development_v3.verify import verify


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prep = commands.add_parser("prepare")
    prep.add_argument("--source", type=Path, required=True)
    prep.add_argument("--output", type=Path, required=True)
    prep.add_argument("--python", type=Path, required=True)
    for name in ("preflight", "verify"):
        cmd = commands.add_parser(name)
        cmd.add_argument("--bundle", type=Path, required=True)
        cmd.add_argument("--identity", required=True)
        if name == "verify":
            cmd.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "prepare":
            result = prepare(args.source, args.output, python=args.python)
        elif args.command == "preflight":
            manifest = preflight(args.bundle, args.identity)
            result = dict(mode="PREFLIGHT_PASSED_NOT_STARTED", snapshot_identity=args.identity, files=len(manifest["files"]))
        else:
            result = verify(args.bundle, args.identity, output=args.output)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result.get("passed", True) else 1
    except (PreflightError, OSError) as error:
        print("STOPPED: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
