"""Phase12E V1 frozen, offline contract. Importing performs no runtime work."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'experiments/phase12e/four_family_controlled_validation_v1'
OLD = ROOT / 'experiments/phase12a/labeled_campaign_preflight_v1'
CAMPAIGN = 'phase12e-four-family-controlled-validation-v1'
SESSION = 'phase12e-four-family-controlled-validation-v1-primary-001'
FAMILIES = ('601', '602', '603', '604')
RULE_HASH = '59b13387a0905518dea1af4a4aff9727ce3ddbea160299be6e91c142dba3395a'
AUTH_PHRASE = 'EXECUTE SEPARATELY AUTHORIZED PHASE12E V1'
FILES = ('capture.pcap','conn.log','dns.log','files.log','http.log','packet_filter.log',
         'quic.log','ssl.log','weird.log','x509.log')


def read(path):
    return json.loads(Path(path).read_text())


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()


def sha(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


def filehash(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def write_new(path, obj):
    with Path(path).open('x') as f:
        f.write(json.dumps(obj, indent=2, sort_keys=True) + '\n')


def no_symlinks(path):
    for p in (path, *path.parents):
        if p.is_symlink():
            raise ValueError('Symlink forbidden')


def verify(expected=None, *, installed=False):
    m = read(OUT / 'integrity_manifest.json')
    if sha(m['files']) != m['campaign_protocol_sha256']:
        raise ValueError('Successor protocol digest mismatch')
    if expected is not None and expected != m['campaign_protocol_sha256']:
        raise ValueError('Separately authorized hash differs')
    for name, digest in m['files'].items():
        path = ROOT / name
        no_symlinks(path)
        if not path.is_relative_to(ROOT) or filehash(path) != digest:
            raise ValueError('Frozen file changed: ' + name)
    manifest = read(OUT / 'campaign_manifest.json')
    if manifest['campaign_id'] != CAMPAIGN or manifest['session_id'] != SESSION:
        raise ValueError('Not this successor campaign')
    if installed:
        import shutil
        for name, binding in read(OUT/'tool_bindings.json')['executables'].items():
            if shutil.which(name)!=binding['path'] or filehash(binding['path'])!=binding['sha256']:
                raise ValueError('Executable identity changed: '+name)
        for name, digest in read(OLD / 'source_producibility_assessment.json')['installed_script_hashes'].items():
            if filehash(name) != digest:
                raise ValueError('Installed Zeek script changed: ' + name)
    return m['campaign_protocol_sha256']


def reservation(*, must_be_absent=True):
    manifest = read(OUT / 'campaign_manifest.json')
    expected = dict(session_relative_path='data/lab_capture/'+SESSION,
                    replay_relative_path='data/lab_replay_input/phase12e/'+SESSION,
                    runtime_relative_path='build/phase12e/'+SESSION)
    if any(manifest[k] != v for k,v in expected.items()):
        raise ValueError('Reservation mismatch')
    paths = {k:ROOT/v for k,v in expected.items()}
    for path in paths.values():
        no_symlinks(path)
        if must_be_absent and path.exists():
            raise ValueError('Reservation already exists; preserve it; no whole-run retry')
    return paths


def originals():
    rows = {r['TRIAL_ID']:r for r in read(OUT/'trial_manifest.json')['primary_trials']}
    return [rows[tid] for tid in read(OUT/'trial_order.json')['order']]


def replacement(row):
    if row.get('is_replacement'):
        raise ValueError('No second replacement')
    return dict(row, TRIAL_ID=row['replacement_id'], client_source_port=row['replacement_source_port'],
                original_trial_id=row['TRIAL_ID'], is_replacement=True)


def replacement_reason(receipt):
    # Only independently observed mechanics; no detector or source inputs accepted.
    if set(receipt) != {'exit_code','action_completed','journal_valid'}:
        raise ValueError('Nonmechanical replacement input')
    if not receipt['journal_valid']:
        return 'JOURNAL_FAILURE'
    if receipt['exit_code'] != 0:
        return 'CLIENT_ACTION_FAILED'
    if not receipt['action_completed']:
        return 'SERVER_UNAVAILABLE'
    return None


def client_argv(session, row):
    from evidence_first_soc.smoke_gate.protocol import plan, client_argv as old_client
    allowed = originals()
    if row not in allowed + [replacement(r) for r in allowed]:
        raise ValueError('Not an exact frozen successor action')
    original = next(r for r in plan(ROOT) if r['CONDITION_ID']==row['CONDITION_ID'])
    argv = old_client(ROOT, session, original)
    flag = '--source-port' if row['rule_id'][-3:] in ('601','602') else '--local-port'
    argv[argv.index(flag)+1] = str(row['client_source_port'])
    return argv


def capture_argv():
    from evidence_first_soc.smoke_gate.privilege import capture_argv as old_capture
    argv = old_capture(ROOT)
    if argv[4] != '600s':
        raise ValueError('Historical wrapper changed')
    argv[4] = str(read(OUT/'resource_budget.json')['capture_graceful_limit_seconds'])+'s'
    return argv


def receipt_status(planned, code, server_bytes, start_epoch, end_epoch, start_ns, end_ns):
    from evidence_first_soc.campaign_preflight.protocol import action_label
    lines = server_bytes.splitlines()
    if planned['rule_id'][-3:] in ('601','602'):
        server_ok = lines == [f"completed {planned['client_source_port']}".encode()]
    else:
        server_ok = len(lines)==1 and lines[0].startswith(b'127.0.0.1 ') and b' 204 ' in lines[0]
    elapsed = (end_ns-start_ns)/1e9
    timing = 0 <= elapsed <= 8 and abs(end_epoch-start_epoch-elapsed)<=1
    receipt = dict(exit_code=code, action_completed=server_ok, journal_valid=timing)
    return receipt, action_label(planned['planned_label'], receipt)


def validate_schedule(entries, *, complete):
    """Verify exact ordered originals and conditional replacements, even partial prefixes."""
    at = 0
    for row in originals():
        if at == len(entries):
            if complete:
                raise ValueError('Missing original')
            break
        entry = entries[at]
        if entry['TRIAL_ID'] != row['TRIAL_ID']:
            raise ValueError('Original order changed')
        at += 1
        reason = replacement_reason(entry['receipt'])
        if reason:
            if at == len(entries):
                if complete:
                    raise ValueError('Missing declared mechanical replacement')
                break
            rep = entries[at]
            if rep['TRIAL_ID'] != row['replacement_id'] or rep['replacement_reason'] != reason:
                raise ValueError('Replacement order or reason changed')
            at += 1
    if at != len(entries):
        raise ValueError('Unexpected extra trial')
