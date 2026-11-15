"""Explicit source lineage. Never discovers or mutates workstation projects."""
import hashlib
import json
import stat
from . import ROOT, BASE

CANDIDATE_PIN = '1dd5752615e0c0b9989a1aad8cb4331de94ae5d09886d2e88b5ec8b90b91b78d'
FROZEN_PIN = '02acd4eb637d792212757c89b48a27c997905425392ae534bd49e4dc0c776115'
PACKET_PIN = '721c066d22c04054960b5d5d64877691cd54e25f84d05168242274e62767017c'


def pin(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                    ensure_ascii=True, allow_nan=False).encode('ascii')).hexdigest()


def inventory(directory):
    result = {}
    for path in sorted(directory.rglob('*')):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError('NONREGULAR_SOURCE_FILE')
        raw = path.read_bytes()
        result[path.relative_to(directory).as_posix()] = {
            'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
    return result


def baseline_pins():
    candidate, frozen = inventory(BASE / 'candidate'), inventory(BASE / 'frozen')
    if len(candidate) != 58 or pin(candidate) != CANDIDATE_PIN:
        raise ValueError('ACCEPTED_009_SOURCE_CHANGED')
    if len(frozen) != 69 or pin(frozen) != FROZEN_PIN:
        raise ValueError('FROZEN_V2_SOURCE_CHANGED')
    return {'candidate': CANDIDATE_PIN, 'frozen': FROZEN_PIN}


def source_inventory():
    result = {}
    for name in ('efs_bridge', 'bridge_tests', 'protocol', 'docs'):
        for path, data in inventory(ROOT / name).items():
            result[name + '/' + path] = data
    for name in ('run_bridge.py', 'README.txt'):
        path = ROOT / name
        if path.exists():
            raw = path.read_bytes()
            result[name] = {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
    return result

