#!/usr/bin/env python3
"""Offline custody tools. Never starts sensors, executes evidence or contacts hosts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

ROOT = Path(__file__).resolve().parents[1]
FAMILIES = ('suricata', 'zeek', 'wazuh', 'sysmon', 'snort')

def sha(data):
    return hashlib.sha256(data).hexdigest()

def safe(path, base=None):
    p = Path(os.path.abspath(path))
    base = base or ROOT / 'data'
    if p == base or base not in p.parents:
        raise ValueError('path must be a child of the private data directory')
    for node in (p, *p.parents):
        if node.is_symlink():
            raise ValueError('symlinks are forbidden')
    return p

def read_regular(p):
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError('regular files required')
        return stream.read()

def write_new(p, obj):
    p = safe(p)
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(obj, stream, indent=2, sort_keys=True)
        stream.write('\n')

def files(root):
    root = safe(root)
    if not root.is_dir():
        raise ValueError('input directory missing')
    for family in FAMILIES:
        folder = safe(root / family)
        if not folder.exists():
            continue
        for p in sorted(folder.rglob('*')):
            safe(p)
            if p.is_dir():
                continue
            yield family, p, read_regular(p)

PATTERNS = {
    'authorization_header': rb'(?i)authorization["\x27\s]*[:=]',
    'bearer_token': rb'(?i)\bbearer\s+[^\s"\x27,}]+',
    'api_key': rb'(?i)(?:api[_-]?key|access[_-]?token|secret[_-]?key)["\x27\s]*[:=]',
    'password_field': rb'(?i)(?:password|passwd|pwd)["\x27\s]*[:=]',
    'cookie': rb'(?i)(?:set-cookie|cookie)["\x27\s]*[:=]',
}

def scan(paths):
    findings = []
    for p in paths:
        raw = read_regular(p)
        file_id = 'file-' + sha(str(p).encode())[:16]
        for number, line in enumerate(raw.splitlines(), 1):
            for category, pattern in PATTERNS.items():
                if re.search(pattern, line):
                    findings.append({'file': file_id, 'record_locator': {'physical_line': number},
                                     'category': category, 'fingerprint': '[REDACTED]'})
    return findings

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    prep = sub.add_parser('prepare', help='validate arguments; always stop at installation/configuration gate')
    prep.add_argument('--interface', required=True)
    prep.add_argument('--output', required=True)
    prep.add_argument('--duration', type=int, default=1200)
    imp = sub.add_parser('import-file', help='copy a CLOSED saved file without conversion')
    imp.add_argument('--source', required=True)
    imp.add_argument('--family', choices=FAMILIES, required=True)
    imp.add_argument('--name', required=True, help='non-sensitive destination basename')
    manifest = sub.add_parser('manifest')
    manifest.add_argument('--input', required=True)
    manifest.add_argument('--metadata', required=True)
    manifest.add_argument('--output', required=True)
    scanner = sub.add_parser('scan')
    scanner.add_argument('files', nargs='+')
    args = parser.parse_args()
    if args.command == 'prepare':
        safe(args.output, ROOT / 'data' / 'lab_capture')
        if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}', args.interface):
            raise ValueError('invalid interface name')
        if not (Path('/sys/class/net') / args.interface).exists():
            raise ValueError('interface unavailable')
        if not 600 <= args.duration <= 1800:
            raise ValueError('duration must be 600 through 1800 seconds')
        print('REQUIRES_SENSOR_INSTALLATION: preparation only; no capture backend enabled. Recheck installation, scope and sensor configuration before implementing launch.', file=sys.stderr)
        return 2
    if args.command == 'scan':
        findings = scan([Path(p) for p in args.files])
        print(json.dumps(findings, indent=2))
        return 1 if findings else 0
    if args.command == 'import-file':
        source = Path(os.path.abspath(args.source))
        if any(p.is_symlink() for p in (source, *source.parents)):
            raise ValueError('symlink source refused')
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}', args.name):
            raise ValueError('use a simple non-sensitive filename')
        raw = read_regular(source)
        if not raw:
            raise ValueError('empty telemetry refused')
        dest = safe(ROOT / 'data/lab_replay_input' / args.family / args.name)
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
        if read_regular(source) != raw or read_regular(dest) != raw:
            raise ValueError('copy verification failed; preserve files and investigate changing source')
        print(json.dumps({'byte_length': len(raw), 'sha256': sha(raw)}))
        return 0
    metadata = json.loads(read_regular(safe(args.metadata)))
    required = {'sensor_versions', 'collection_start', 'collection_end', 'interface', 'acquisition_notes', 'activity_journal_path', 'REAL_LAB_DATA', 'command_config_metadata'}
    if set(metadata) != required:
        raise ValueError('metadata keys must match capture manifest template')
    if metadata['REAL_LAB_DATA'] not in ('UNLABELED_BACKGROUND', 'BENIGN_ACTIVITY_LOGGED'):
        raise ValueError('unsupported data label')
    if metadata['REAL_LAB_DATA'] == 'BENIGN_ACTIVITY_LOGGED' and not metadata['activity_journal_path']:
        raise ValueError('activity-logged label requires a journal')
    if metadata['activity_journal_path']:
        read_regular(safe(metadata['activity_journal_path']))
    entries = [{'source_family': family, 'relative_path': str(p.relative_to(safe(args.input))),
                'byte_length': len(raw), 'sha256': sha(raw)} for family, p, raw in files(args.input)]
    entries.sort(key=lambda item: item['relative_path'])
    if not entries or not any(e['byte_length'] for e in entries):
        raise ValueError('no real input; dataset ID not assigned')
    canonical = json.dumps(entries, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
    write_new(args.output, {'dataset_id': sha(canonical), 'source_families': sorted({e['source_family'] for e in entries}),
                            'files': entries, **metadata})
    return 0

if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, TypeError):
        print('FAILED: invalid, unsafe, inaccessible, changing or existing input/output; no evidence values printed.', file=sys.stderr)
        sys.exit(2)
