"""Human-invoked custody only: no capture, services, traffic, or source analysis."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import stat
import sys

ROOT = Path('/home/whitehat/Desktop/evidence-first-soc')
MANIFEST = ROOT / 'experiments/phase12d_r2/source_visibility_smoke_retry_v1/smoke_session_manifest.json'
SESSION = '20260915T004309Z-phase12d-r2-source-visibility-smoke-020c07bb6145'
JOURNAL_HASH = '186e8c62a2debecd9430311e95bbaa6e7581af6e983d790dd1e7e8b0448d0458'
FILES = ('capture.pcap', 'conn.log', 'dns.log', 'files.log', 'http.log',
         'packet_filter.log', 'quic.log', 'ssl.log', 'weird.log', 'x509.log')


def regular(path):
    for parent in (path, *path.parents):
        if parent.is_symlink():
            raise ValueError('Symlink forbidden: ' + str(parent))
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError('Nonregular source: ' + str(path))


def inventory(path):
    regular(path)
    before = path.stat()
    digest = hashlib.sha256()
    count = 0
    with path.open('rb') as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(block)
            count += len(block)
    after = path.stat()
    if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino) or count != after.st_size:
        raise ValueError('Source changed during hashing')
    return dict(path=str(path.relative_to(ROOT)), bytes=count, uid=after.st_uid,
                gid=after.st_gid, mode=f'{stat.S_IMODE(after.st_mode):04o}', SHA256=digest.hexdigest())


def main():
    if sys.argv[1:] != ['--human-custody-only'] or os.geteuid() != 0:
        raise SystemExit('Requires human sudo invocation with --human-custody-only')
    os.umask(0o077)
    regular(MANIFEST)
    manifest = json.loads(MANIFEST.read_text())
    assert manifest['session_id'] == SESSION
    assert manifest['session_relative_path'] == 'data/lab_capture/' + SESSION
    assert manifest['replay_relative_path'] == 'data/lab_replay_input/phase12d_r2/' + SESSION
    session = ROOT / manifest['session_relative_path']
    replay = ROOT / manifest['replay_relative_path']
    for path in (session, replay, *replay.parents):
        if path.is_symlink():
            raise ValueError('Symlink forbidden')
    if replay.exists():
        raise ValueError('Replay reservation already exists; preserve and inspect it')
    state = json.loads((session / 'collection_state.json').read_text())
    assert state['status'] == 'SMOKE_ACTIONS_CLOSED_ANALYSIS_PENDING'
    assert state['capture_exit_status'] == 0 and state['smoke_actions_executed'] == 10
    assert state['PRIMARY_CAMPAIGN_TRIALS_EXECUTED'] == state['CAMPAIGN_TRIALS_EXECUTED'] == 0
    assert inventory(session / 'journal/actions.jsonl')['SHA256'] == JOURNAL_HASH
    sources = [session / 'zeek' / name for name in FILES]
    # Inventory every regular non-key authoritative file, before creating any copy.
    all_sources = sorted(p for p in session.rglob('*') if not p.is_dir())
    excluded = [p for p in all_sources if p.name == 'key.pem']
    all_sources = [p for p in all_sources if p not in excluded]
    authoritative = [inventory(p) for p in all_sources]
    indexed = {r['path']: r for r in authoritative}
    for source in sources:
        assert indexed[str(source.relative_to(ROOT))]['mode'] == '0600'
    account = pwd.getpwnam('whitehat')
    missing = []
    parent = replay
    while not parent.exists():
        missing.append(parent)
        parent = parent.parent
    for directory in reversed(missing):
        directory.mkdir(mode=0o700)
        os.chown(directory, account.pw_uid, account.pw_gid)
    copies = []
    for source in sources:
        target = replay / source.name
        with source.open('rb') as src, target.open('xb') as dst:
            for block in iter(lambda: src.read(1024 * 1024), b''):
                dst.write(block)
            dst.flush()
            os.fsync(dst.fileno())
        os.chown(target, account.pw_uid, account.pw_gid)
        copied = inventory(target)
        original = indexed[str(source.relative_to(ROOT))]
        assert (copied['bytes'], copied['SHA256']) == (original['bytes'], original['SHA256'])
        copies.append(copied)
    after = [inventory(p) for p in all_sources]
    assert after == authoritative, 'Authoritative metadata or content changed'
    print(json.dumps(dict(session_id=SESSION, authoritative=authoritative,
        authoritative_after=after, replay=copies, excluded_private_keys=[str(p.relative_to(ROOT)) for p in excluded],
        AUTHORITATIVE_HASH_FAILURES=0, REPLAY_COPY_HASH_MISMATCHES=0,
        source_analysis_executed=False), indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
