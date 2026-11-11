"""Finite trusted-local completed-segment handoff; no collection or response."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import Annotated, Literal

from pydantic import Field, StrictInt, model_validator
from evidence_first_soc.ir import Typed
from .adapter import Scope, canonical, identity, strict_object
from .cli import snapshot, replay as endpoint_replay
from .routing import PROFILE, Policy, route

VERSION = 'endpoint-handoff/1.0.0'
TOKEN = r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$'
SHA = r'^[0-9a-f]{64}$'
META_LIMIT = 65536
ERRORS = (ValueError, OSError, TypeError, AttributeError, OverflowError, RecursionError)


class ApprovedSource(Typed):
    source_id: str = Field(pattern=TOKEN)
    source: Literal['tracee']
    source_profile: Literal['tracee-v0.24.1-openat-numeric']
    host: str = Field(min_length=1, max_length=256)
    boot: str = Field(min_length=1, max_length=256)
    collector_session: str = Field(min_length=1, max_length=256)
    sensor: str = Field(min_length=1, max_length=256)
    network_namespace: str | None = None
    clock_error_ns: StrictInt | None = Field(default=None, ge=0)


class Configuration(Typed):
    schema_version: Literal['endpoint-inbox-config/1.0.0']
    sources: list[ApprovedSource] = Field(min_length=1, max_length=100)

    @model_validator(mode='after')
    def unique(self):
        keys = [(s.source_id, s.boot, s.collector_session) for s in self.sources]
        if len(set(keys)) != len(keys):
            raise ValueError('duplicate approved source/boot/collector-session')
        return self


class Segment(Typed):
    schema_version: Literal['endpoint-segment/1.0.0']
    publication: Literal['COMPLETE']
    source_id: str = Field(pattern=TOKEN)
    source: str
    source_profile: str
    boot: str = Field(min_length=1, max_length=256)
    collector_session: str = Field(min_length=1, max_length=256)
    segment_id: str = Field(pattern=TOKEN)
    file: Literal['tracee.jsonl']
    byte_length: StrictInt = Field(ge=1)
    sha256: str = Field(pattern=SHA)
    record_count: StrictInt = Field(ge=1)


class Limits(Typed):
    max_inbox_entries: StrictInt = Field(default=1000, ge=1, le=10000)
    max_segments: StrictInt = Field(default=10, ge=1, le=100)
    max_segment_bytes: StrictInt = Field(default=8 * 1024**2, ge=1, le=16 * 1024**2)
    max_segment_records: StrictInt = Field(default=1000, ge=1, le=5000)
    max_batch_bytes: StrictInt = Field(default=32 * 1024**2, ge=1, le=64 * 1024**2)
    max_batch_records: StrictInt = Field(default=5000, ge=1, le=10000)


class Acceptance(Typed):
    kind: Literal['ENDPOINT_SEGMENT_ACCEPTANCE']
    version: Literal['endpoint-handoff/1.0.0']
    segment: Segment
    approved_source: ApprovedSource
    segment_key: str = Field(pattern=r'^endpoint_segment_[0-9a-f]{64}$')
    config_sha256: str = Field(pattern=SHA)
    manifest_sha256: str = Field(pattern=SHA)
    rule_sha256: str = Field(pattern=SHA)
    source_key: str = Field(pattern=r'^endpoint_source_[0-9a-f]{64}$')
    routing_id: str = Field(pattern=r'^endpoint_route_[0-9a-f]{64}$')
    candidate_ids: list[Annotated[str, Field(pattern=r'^candidate_[0-9a-f]{64}$')]]
    case_ids: list[Annotated[str, Field(pattern=r'^endpoint_case_[0-9a-f]{64}$')]]
    implementation_sha256: str = Field(pattern=SHA)
    acceptance_id: str = Field(pattern=r'^endpoint_acceptance_[0-9a-f]{64}$')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (canonical(value) + '\n').encode()


@contextmanager
def directory(path):
    """Open every directory component without following links, including ancestors."""
    path = Path(os.path.abspath(path))
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = following
        yield fd
    finally:
        os.close(fd)


def read_file(fd, name, limit):
    """Read one flat regular file through a pinned directory FD, not a resolved path."""
    if '/' in name or name in ('.', '..'):
        raise ValueError('unsafe filename')
    child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    try:
        before = os.fstat(child)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError('regular file with exactly one link required')
        if before.st_size > limit:
            raise ValueError('file size exceeds processing limit')
        with os.fdopen(os.dup(child), 'rb') as stream:
            raw = stream.read(limit)
        after = os.fstat(child)
        if len(raw) > limit or (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns) or len(raw) != after.st_size:
            raise ValueError('file changed during bounded read')
        return raw
    finally:
        os.close(child)


def local_file(path, limit):
    with directory(Path(path).parent) as fd:
        return read_file(fd, Path(path).name, limit)


def publish(path, raw):
    """Atomic no-replace publication; interrupted writes cannot poison final files."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix='.handoff-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fchmod(stream.fileno(), 0o444)
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            if path.read_bytes() != raw:
                raise ValueError('persisted artifact conflict: ' + path.name)
        os.unlink(temporary)
        temporary = None
        with directory(path.parent) as parent:
            os.fsync(parent)
    finally:
        if temporary is not None:
            os.unlink(temporary)


def segment_key(segment):
    return identity('endpoint_segment', segment.source_id, segment.boot,
                    segment.collector_session, segment.segment_id)


def scope_for(segment, approved):
    return Scope(host=approved.host, boot=approved.boot, collector=approved.collector_session,
        sensor=approved.sensor, capture='segment:' + segment.source_id + ':' + segment.segment_id,
        network_namespace=approved.network_namespace, clock_error_ns=approved.clock_error_ns)


def bind_source(segment, config):
    approved = next((s for s in config.sources if
        (s.source_id, s.boot, s.collector_session) ==
        (segment.source_id, segment.boot, segment.collector_session)), None)
    if approved is None or (segment.source, segment.source_profile) != (approved.source, approved.source_profile):
        raise ValueError('source profile or captured scope is not operator-approved')
    return approved


def replay_acceptance(path):
    path = Path(path)
    accepted = Acceptance.model_validate(strict_object(path.read_bytes()))
    body = accepted.model_dump(mode='json', exclude={'acceptance_id'})
    if accepted.acceptance_id != identity('endpoint_acceptance', body):
        raise ValueError('acceptance content identity mismatch')
    if accepted.implementation_sha256 != digest(Path(__file__).read_bytes()):
        raise ValueError('handoff implementation changed')
    segment = accepted.segment
    if accepted.segment_key != segment_key(segment):
        raise ValueError('segment identity mismatch')
    if path.parent.name != accepted.segment_key or path.name != accepted.rule_sha256 + '.accepted.json':
        raise ValueError('acceptance location mismatch')
    root = path.parent.parent.parent
    segment_root = root / 'endpoint-handoff' / accepted.segment_key
    config_bytes = (root / 'endpoint-handoff' / 'configs' / (accepted.config_sha256 + '.json')).read_bytes()
    if digest(config_bytes) != accepted.config_sha256:
        raise ValueError('operator configuration changed')
    approved = bind_source(segment, Configuration.model_validate(strict_object(config_bytes)))
    if approved != accepted.approved_source:
        raise ValueError('approved source mismatch')
    manifest_bytes = (segment_root / 'producer-manifest.json').read_bytes()
    if digest(manifest_bytes) != accepted.manifest_sha256 or Segment.model_validate(strict_object(manifest_bytes)) != segment:
        raise ValueError('producer manifest changed')
    reservation = strict_object((segment_root / 'reservation.json').read_bytes())
    if reservation != dict(state='RESERVED', segment=segment.model_dump(mode='json'),
                           approved_source=approved.model_dump(mode='json')):
        raise ValueError('segment reservation changed')
    source_root = root / 'endpoint' / accepted.source_key
    raw = (source_root / 'source.jsonl').read_bytes()
    scope = scope_for(segment, approved)
    if (len(raw), digest(raw), raw.count(b'\n')) != (segment.byte_length, segment.sha256, segment.record_count) or not raw.endswith(b'\n'):
        raise ValueError('accepted source bytes mismatch')
    if accepted.source_key != identity('endpoint_source', scope.model_dump(mode='json'), digest(raw)):
        raise ValueError('accepted source identity mismatch')
    source = endpoint_replay(source_root / 'manifest.json')
    result = endpoint_replay(source_root / (accepted.routing_id + '.json'))
    if source['scope'] != scope.model_dump(mode='json') or result['input'] != source or result['rule_sha256'] != accepted.rule_sha256:
        raise ValueError('accepted routing binding mismatch')
    if accepted.candidate_ids != [c['candidate_id'] for c in result['candidates']] or accepted.case_ids != [c['case_id'] for c in result['cases']]:
        raise ValueError('accepted findings mismatch')
    for cid in accepted.candidate_ids:
        if strict_object((root / 'candidates' / (cid + '.json')).read_bytes()) != dict(
                endpoint_source=accepted.source_key, endpoint_route=accepted.routing_id):
            raise ValueError('candidate index mismatch')
    return accepted, result


def persist(segment, approved, manifest_bytes, raw, config_bytes, rules, store):
    """Reserve identity first; acceptance is the final commit marker, scoped by rule hash."""
    key = segment_key(segment)
    root = store.root / 'endpoint-handoff' / key
    reserved = dict(state='RESERVED', segment=segment.model_dump(mode='json'),
                    approved_source=approved.model_dump(mode='json'))
    reservation = root / 'reservation.json'
    recovering = reservation.exists()
    if recovering and strict_object(reservation.read_bytes()) != reserved:
        return dict(status='CONFLICT', segment_key=key, reason='same segment identity with different content or approved context')
    publish(reservation, encoded(reserved))
    # Preserve the first publication's exact sidecar bytes across semantically identical redelivery.
    producer_manifest = root / 'producer-manifest.json'
    if producer_manifest.exists():
        manifest_bytes = producer_manifest.read_bytes()
        if Segment.model_validate(strict_object(manifest_bytes)) != segment:
            raise ValueError('producer manifest conflicts with reservation')
    publish(producer_manifest, manifest_bytes)
    rule_sha = digest(rules)
    receipt = root / (rule_sha + '.accepted.json')
    if receipt.exists():
        acceptance, result = replay_acceptance(receipt)
        return dict(status='DUPLICATE', segment_key=key, acceptance=str(receipt),
                    routing_manifest=str(store.root / 'endpoint' / acceptance.source_key / (result['bundle_id'] + '.json')),
                    candidate_ids=acceptance.candidate_ids, case_ids=acceptance.case_ids)
    scope = scope_for(segment, approved)
    source_key = identity('endpoint_source', scope.model_dump(mode='json'), digest(raw))
    source_root = store.root / 'endpoint' / source_key
    publish(source_root / 'source.jsonl', raw)
    source = snapshot(source_root, scope)
    publish(source_root / 'manifest.json', encoded(source))
    result = route(source_root, source, rules)
    routing_manifest = source_root / (result['bundle_id'] + '.json')
    publish(source_root / (result['bundle_id'] + '.rule.json'), rules)
    for case in result['cases']:
        publish(source_root / (case['case_id'] + '.json'), encoded(case))
    publish(routing_manifest, encoded(result))
    for candidate in result['candidates']:
        publish(store.root / 'candidates' / (candidate['candidate_id'] + '.json'),
            encoded(dict(endpoint_source=source_key, endpoint_route=result['bundle_id'])))
    config_sha = digest(config_bytes)
    publish(store.root / 'endpoint-handoff' / 'configs' / (config_sha + '.json'), config_bytes)
    if endpoint_replay(routing_manifest) != result:
        raise ValueError('routing persistence verification failed')
    body = dict(kind='ENDPOINT_SEGMENT_ACCEPTANCE', version=VERSION,
        segment=segment.model_dump(mode='json'), approved_source=approved.model_dump(mode='json'),
        segment_key=key, config_sha256=config_sha, manifest_sha256=digest(manifest_bytes),
        rule_sha256=rule_sha, source_key=source_key, routing_id=result['bundle_id'],
        candidate_ids=[c['candidate_id'] for c in result['candidates']],
        case_ids=[c['case_id'] for c in result['cases']], implementation_sha256=digest(Path(__file__).read_bytes()))
    acceptance = Acceptance.model_validate(dict(body, acceptance_id=identity('endpoint_acceptance', body)))
    publish(receipt, encoded(acceptance.model_dump(mode='json')))
    return dict(status='ACCEPTED', segment_key=key, reservation_reused=recovering,
                acceptance=str(receipt), routing_manifest=str(routing_manifest),
                candidate_ids=acceptance.candidate_ids, case_ids=acceptance.case_ids)


def accept(inbox, config_bytes, rules, limits, store):
    config = Configuration.model_validate(strict_object(config_bytes))
    policy = Policy.model_validate(strict_object(rules))
    if policy.source_profile != PROFILE or policy.operation != 'openat':
        raise ValueError('handoff requires supported endpoint openat policy')
    entries = []
    used_bytes = used_records = attempts = source_bytes_read = 0
    lock_path = store.root / 'endpoint-handoff' / '.lock'
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open('a+b') as lock, directory(inbox) as fd:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('another handoff invocation holds the store lock') from None
        names = []
        with os.scandir(fd) as scan:
            for entry in scan:
                if len(names) == limits.max_inbox_entries:
                    entries.append(dict(status='DEFERRED', reason='inbox discovery limit exceeded; no segments processed',
                                        unseen_entries='UNKNOWN; use a smaller operator-selected inbox'))
                    break
                names.append(entry.name)
        if not entries:
            for name in sorted(names):
                if not name.endswith('.ready'):
                    entries.append(dict(entry=name, status='INCOMPLETE', reason='not a completed .ready publication'))
                    continue
                if attempts >= limits.max_segments:
                    entries.append(dict(entry=name, status='DEFERRED', reason='segment attempt limit'))
                    continue
                attempts += 1
                try:
                    if not re.fullmatch(TOKEN[:-1] + r'\.ready$', name):
                        raise ValueError('invalid ready directory name')
                    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    try:
                        # At most three entries examined; no unbounded child listing.
                        children = []
                        with os.scandir(child) as scan:
                            for item in scan:
                                children.append(item.name)
                                if len(children) > 2:
                                    break
                        if set(children) != {'manifest.json', 'tracee.jsonl'} or len(children) != 2:
                            raise ValueError('ready directory must contain exactly manifest.json and tracee.jsonl')
                        manifest_bytes = read_file(child, 'manifest.json', META_LIMIT)
                        segment = Segment.model_validate(strict_object(manifest_bytes))
                        if name != segment.segment_id + '.ready':
                            raise ValueError('ready directory and segment identity differ')
                        approved = bind_source(segment, config)
                        if segment.byte_length > limits.max_segment_bytes or segment.record_count > limits.max_segment_records:
                            raise ValueError('per-segment byte/record limit')
                        if used_bytes + segment.byte_length > limits.max_batch_bytes or used_records + segment.record_count > limits.max_batch_records:
                            entries.append(dict(entry=name, status='DEFERRED', reason='batch byte/record limit'))
                            continue
                        # Charge declared read/record allowances before any read, including failed reads.
                        # Actual count must agree before the existing parser is invoked.
                        used_bytes += segment.byte_length
                        used_records += segment.record_count
                        raw = read_file(child, segment.file, segment.byte_length)
                        source_bytes_read += len(raw)
                        count = raw.count(b'\n')
                        if count > limits.max_segment_records:
                            raise ValueError('actual record count exceeds processing limit')
                        if len(raw) != segment.byte_length or digest(raw) != segment.sha256:
                            raise ValueError('segment size/digest mismatch')
                        if not raw.endswith(b'\n') or count != segment.record_count:
                            raise ValueError('completed JSONL newline/record count mismatch')
                    finally:
                        os.close(child)
                except ERRORS as exc:
                    entries.append(dict(entry=name, status='REJECTED', reason=str(exc)[:1000]))
                    continue
                try:
                    outcome = persist(segment, approved, manifest_bytes, raw, config_bytes, rules, store)
                except ERRORS as exc:
                    outcome = dict(status='FAILED', segment_key=segment_key(segment),
                        reason=str(exc)[:1000], recovery='no new acceptance claimed; retain inbox and retry same segment/rule')
                entries.append(dict(entry=name, **outcome))
    body = dict(kind='ENDPOINT_HANDOFF_REPORT', version=VERSION, limits=limits.model_dump(),
        segment_attempts=attempts, source_bytes_read=source_bytes_read,
        source_byte_budget_charged=used_bytes, record_budget_charged=used_records,
        entries=entries, response_actions=[])
    report = store.root / 'endpoint-handoff' / 'reports' / (identity('handoff_report', body) + '.json')
    publish(report, encoded(body))
    return dict(report=str(report), **body)


def add_commands(commands):
    parser = commands.add_parser('endpoint-handoff', help='finite completed local Tracee segment handoff')
    nested = parser.add_subparsers(dest='handoff_command', required=True)
    command = nested.add_parser('accept')
    command.add_argument('inbox', type=Path)
    command.add_argument('--config', type=Path, required=True)
    command.add_argument('--rules', type=Path, required=True)
    for name, field in Limits.model_fields.items():
        command.add_argument('--' + name.replace('_', '-'), type=int, default=field.default)
    nested.add_parser('replay').add_argument('acceptance', type=Path)


def dispatch(args, store):
    if args.handoff_command == 'replay':
        accepted, result = replay_acceptance(args.acceptance)
        print(json.dumps(dict(verified=True, acceptance=accepted.model_dump(mode='json'),
                              routing_manifest=result['bundle_id']), indent=2))
        return 0
    limits = Limits.model_validate({name: getattr(args, name) for name in Limits.model_fields})
    result = accept(args.inbox, local_file(args.config, META_LIMIT), local_file(args.rules, META_LIMIT), limits, store)
    print(json.dumps(result, indent=2))
    return int(any(e['status'] in ('REJECTED', 'CONFLICT', 'FAILED') for e in result['entries']))
