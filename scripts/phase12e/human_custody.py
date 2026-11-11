"""Versioned human-only custody for the single Phase12E reservation; stdlib only.

Reuses the reviewed R2 regular-file inventory primitive, never its smoke main().
"""
import importlib.util
import os
from pathlib import Path
import pwd
import stat
import sys
from scripts.phase12e import protocol as p


def inventory(path):
    spec = importlib.util.spec_from_file_location('phase12d_custody_inventory',
        p.ROOT / 'scripts/phase12d_r2/human_custody.py')
    old = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(old)
    old.ROOT = p.ROOT
    result = old.inventory(path)
    st = path.stat()
    return dict(result, mtime_ns=st.st_mtime_ns, inode=st.st_ino)


def closed_inventory(session):
    files = sorted(session.rglob('*'))
    for path in files:
        p.no_symlinks(path)
        if not path.is_file() and not path.is_dir():
            raise ValueError('Nonregular evidence')
    return [inventory(f) for f in files if f.is_file() and f != session/'server/key.pem']


def copy_exact(source, target, uid, gid):
    before = inventory(source)
    p.no_symlinks(target)
    with source.open('rb') as src, target.open('xb') as dst:
        for block in iter(lambda: src.read(1024*1024), b''):
            dst.write(block)
        dst.flush()
        os.fsync(dst.fileno())
    os.chown(target, uid, gid)
    copied = inventory(target)
    if (before['bytes'], before['SHA256']) != (copied['bytes'], copied['SHA256']):
        raise ValueError('Replay hash/size mismatch')
    if inventory(source) != before:
        raise ValueError('Authoritative source changed')
    return copied


def main():
    if len(sys.argv)!=3 or sys.argv[1]!='--human-custody-only' or os.geteuid()!=0:
        raise SystemExit('Requires exact human sudo custody mode and authorized hash')
    protocol_hash = p.verify(sys.argv[2])
    os.umask(0o077)
    paths = p.reservation(must_be_absent=False)
    session, replay = paths['session_relative_path'], paths['replay_relative_path']
    if replay.exists():
        raise ValueError('Replay already exists; preserve successful or partial custody')
    state = p.read(session/'collection_state.json')
    if (state['protocol_hash']!=protocol_hash or state['campaign_id']!=p.CAMPAIGN or
        state['session_id']!=p.SESSION or state['capture_exit_status']!=0 or
        not state['owned_services_closed'] or not state['capture_end_utc'] or
        state['status'] not in ('PRIMARY_SCHEDULE_COMPLETE','STOPPED_PARTIAL_NO_RETRY')):
        raise ValueError('Actual clean capture/service closure not established')
    seal = p.read(session/'journal/seal.json')
    journal_hash = p.filehash(session/'journal/actions.jsonl')
    if journal_hash!=state['closed_journal_sha256'] or journal_hash!=seal['journal_sha256']:
        raise ValueError('Closed journal hash mismatch')
    for name, digest in seal['receipt_hashes'].items():
        if Path(name).name!=name or p.filehash(session/'journal'/name)!=digest:
            raise ValueError('Receipt seal mismatch')
    before = closed_inventory(session)
    telemetry = [e for e in before if Path(e['path']).parent == (session/'zeek').relative_to(p.ROOT)]
    available = {Path(e['path']).name for e in telemetry}
    if 'capture.pcap' not in available or not available <= set(p.FILES):
        raise ValueError('Unexpected or missing capture inventory')
    if any(e['mode']!='0600' for e in before):
        raise ValueError('Unexpected authoritative mode; do not repair metadata')
    account = pwd.getpwnam('whitehat')
    missing = []
    parent = replay
    while not parent.exists():
        missing.append(parent)
        parent = parent.parent
    for directory in reversed(missing):
        directory.mkdir(mode=0o700)
        os.chown(directory, account.pw_uid, account.pw_gid)
    copies = [copy_exact(session/'zeek'/name, replay/name, account.pw_uid, account.pw_gid)
              for name in p.FILES if name in available]
    after = closed_inventory(session)
    if before!=after:
        raise ValueError('Authoritative inventory changed after copying')
    import json
    print(json.dumps(dict(campaign_id=p.CAMPAIGN,session_id=p.SESSION,protocol_hash=protocol_hash,
        authoritative=before,authoritative_after=after,replay=copies,
        absent_replay_families=sorted(set(p.FILES)-available),excluded_private_keys=['server/key.pem'],
        journal_sha256=journal_hash,AUTHORITATIVE_HASH_FAILURES=0,REPLAY_COPY_HASH_MISMATCHES=0,
        source_analysis_executed=False),indent=2,sort_keys=True))


if __name__=='__main__':
    main()
