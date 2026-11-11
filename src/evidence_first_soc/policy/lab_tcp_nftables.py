"""Undeployed one-action libnftables 1.1.3 adapter. Never imported by the CLI.

No bootstrap/entry point is supplied. Engine's TEST_DOUBLE deployment guard stays
closed. Native construction also refuses the source tree, including when root.
Boundary injection is for offline tests, not an authentication or privilege boundary.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import timedelta
from enum import Enum
import ctypes
import fcntl
import json
import math
import os
from pathlib import Path
import re
import stat
from uuid import UUID

from . import lab_tcp as contract
from . import authorization as auth

API_VERSION = '1.1.3'
MAX_OUTPUT = 65536
MAX_ERROR = 4096
CLONE_NEWNET = 0x40000000
NS_GET_NSTYPE = 0xb703  # Linux nsfs _IO(0xb7, 3)
PREFIX = Path('/usr/libexec/evidence-first-soc-lab-tcp')
REGISTRY = Path('/etc/evidence-first-soc-lab-tcp/enrollment.json')
NAMESPACE = Path('/run/evidence-first-soc-lab-tcp/namespace')
LIBRARY = PREFIX / 'lib/libnftables.so.1'


class State(str, Enum):
    REJECTED = 'DEFINITELY_REJECTED_BEFORE_APPLICATION'
    ACKNOWLEDGED = 'APPLICATION_ACKNOWLEDGED'
    UNCERTAIN = 'APPLICATION_UNCERTAIN'
    OWNED = 'OWNED_EFFECT_OBSERVED'
    ABSENT = 'EFFECT_ABSENT_AT_OBSERVATION'
    INCOMPATIBLE = 'UNSUPPORTED_OR_INCOMPATIBLE_BACKEND'


@dataclass(frozen=True)
class Outcome:
    state: State
    diagnostic: str = ''
    returncode: int | None = None

    def __bool__(self):
        raise TypeError('compare explicit adapter states')


class AdapterError(ValueError):
    def __init__(self, state, diagnostic, returncode=None):
        self.outcome = Outcome(state, diagnostic[:MAX_ERROR], returncode)
        super().__init__(f'{state.value}: {self.outcome.diagnostic}')


@dataclass(frozen=True)
class Reply:
    returncode: int
    output: bytes
    diagnostic: bytes = b''


class CurrentPermission:
    """Protected-helper input, not an application-supplied AUTHORIZED Boolean.

    Reuses the established verifier and exact request bindings after the adapter's
    fresh query, immediately before the mutation call. Recovery never uses it.
    The future helper supplies the envelope, store and protected config provider.
    """
    def __init__(self, envelope, configuration, store, clock):
        self.envelope = contract.Envelope.model_validate(envelope)
        self.configuration = configuration; self.store = store; self.clock = clock

    def validate(self, request):
        config = contract.Configuration.model_validate(self.configuration())
        if request != contract.request_for(self.envelope, config.enrollment, 'INSERT_ONCE'):
            raise AdapterError(State.REJECTED, 'exact authorized action/request mismatch')
        checked = contract.verify(self.envelope, config, self.store, self.clock.utc())
        if checked.state != 'AUTHORIZED':
            raise AdapterError(State.REJECTED, 'current permission: ' + checked.state)


def document(operation, request=None):
    """Closed construction, never a caller JSON forwarder; JSON time unit=SECONDS."""
    if operation == 'QUERY' and request is None:
        command = {'list': {'table': {'family': 'ip', 'name': 'efs_lab_tcp_v1'}}}
    elif operation in ('INSERT_ONCE', 'REMOVE_ONLY'):
        request = contract.ElementRequest.model_validate(request)
        if request.operation != operation:
            raise AdapterError(State.REJECTED, 'operation mismatch')
        element = {'concat': ['127.0.0.1', 18080]}
        if operation == 'INSERT_ONCE':
            element = {'elem': {'val': element, 'timeout': 10, 'comment': request.owner_key}}
        command = {'create' if operation == 'INSERT_ONCE' else 'delete': {'element': {
            'family': 'ip', 'table': 'efs_lab_tcp_v1', 'name': 'blocked_endpoint', 'elem': [element]}}}
    else:
        raise AdapterError(State.REJECTED, 'unknown operation or query parameters')
    return auth.encoded({'nftables': [{'metainfo': {'json_schema_version': 1}}, command]})


# Numeric output flags make protocol and TCP flag comparisons unambiguous. This
# exact structural rule is a provisioning requirement, not runtime repair logic.
RULE = [
    {'match': {'op': '==', 'left': {'meta': {'key': 'l4proto'}}, 'right': 6}},
    {'match': {'op': '==', 'left': {'&': [{'payload': {'protocol': 'tcp', 'field': 'flags'}}, 18]}, 'right': 2}},
    {'match': {'op': '==', 'left': {'concat': [
        {'payload': {'protocol': 'ip', 'field': 'daddr'}},
        {'payload': {'protocol': 'tcp', 'field': 'dport'}}]}, 'right': '@blocked_endpoint'}},
    {'counter': {'packets': 0, 'bytes': 0}},
    {'drop': None},
]


def _object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('duplicate JSON key')
        value[key] = item
    return value


def _plain(value):
    if not isinstance(value, dict):
        raise ValueError('object required')
    result = dict(value)
    handle = result.pop('handle', None)
    if handle is not None and (type(handle) is not int or handle <= 0):
        raise ValueError('invalid object handle')
    return result


def parse_table(raw, *, with_counter=False):
    """Fail-closed exact enrolled layout. Unknown objects/fields are incompatible.

    Version 1.1.3 renders expires as integer seconds (truncates milliseconds).
    This is an observation, not a high-resolution timer or lifetime extension.
    """
    try:
        if not isinstance(raw, bytes) or len(raw) > MAX_OUTPUT:
            raise ValueError('oversized/nonbytes output')
        value = json.loads(raw, object_pairs_hook=_object, parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))
        if set(value) != {'nftables'} or not isinstance(value['nftables'], list) or len(value['nftables']) != 5:
            raise ValueError('missing/extra enrolled objects')
        entries = value['nftables']
        meta = entries[0]
        if set(meta) != {'metainfo'} or set(meta['metainfo']) != {'version', 'release_name', 'json_schema_version'}:
            raise ValueError('invalid metadata')
        if meta['metainfo']['version'] != API_VERSION or type(meta['metainfo']['json_schema_version']) is not int or meta['metainfo']['json_schema_version'] != 1:
            raise ValueError('unqualified API/schema version')
        expected = {
            'table': {'family': 'ip', 'name': 'efs_lab_tcp_v1'},
            'chain': {'family': 'ip', 'table': 'efs_lab_tcp_v1', 'name': 'output', 'type': 'filter', 'hook': 'output', 'prio': 0, 'policy': 'accept'},
            'set': {'family': 'ip', 'table': 'efs_lab_tcp_v1', 'name': 'blocked_endpoint', 'type': ['ipv4_addr', 'inet_service'], 'flags': ['timeout']},
            'rule': {'family': 'ip', 'table': 'efs_lab_tcp_v1', 'chain': 'output', 'expr': RULE},
        }
        seen = set(); elements = []; counter = None
        for entry in entries[1:]:
            if len(entry) != 1:
                raise ValueError('unknown object')
            kind, body = next(iter(entry.items()))
            if kind not in expected or kind in seen:
                raise ValueError('unknown/duplicate provisioned object')
            seen.add(kind); body = _plain(body)
            if kind == 'rule':
                expr = body.get('expr')
                if not isinstance(expr, list) or len(expr) != 5 or set(expr[3]) != {'counter'}:
                    raise ValueError('fixed owned rule/counter required')
                counter = expr[3]['counter']
                if not isinstance(counter, dict) or set(counter) != {'packets', 'bytes'} or any(
                        type(v) is not int or not 0 <= v <= 2**64-1 for v in counter.values()):
                    raise ValueError('invalid owned rule counters')
                body['expr'] = [*expr[:3], {'counter': {'packets': 0, 'bytes': 0}}, expr[4]]
            if kind == 'set':
                elements = body.pop('elem', [])
                # An optional default timeout must also be exactly ten seconds.
                if 'timeout' in body and (type(body['timeout']) is not int or body.pop('timeout') != 10):
                    raise ValueError('incompatible default timeout')
            if auth.encoded(body) != auth.encoded(expected[kind]):
                raise ValueError('enrolled template drift')
        if not isinstance(elements, list) or len(elements) > 1:
            raise ValueError('nonexclusive endpoint set')
        if not elements:
            return (None, None, counter) if with_counter else (None, None)
        item = elements[0]
        if set(item) != {'elem'} or not isinstance(item['elem'], dict):
            raise ValueError('formal timed element required')
        elem = item['elem']
        if set(elem) != {'val', 'timeout', 'expires', 'comment'}:
            raise ValueError('missing/unknown element attributes')
        if auth.encoded(elem['val']) != auth.encoded({'concat': ['127.0.0.1', 18080]}):
            raise ValueError('unexpected endpoint')
        if type(elem['timeout']) is not int or elem['timeout'] != 10 or type(elem['expires']) is not int or not 0 <= elem['expires'] <= 10:
            raise ValueError('invalid seconds timeout/remaining time')
        if not isinstance(elem['comment'], str) or not re.fullmatch(r'lab_tcp_use_[0-9a-f]{64}', elem['comment']):
            raise ValueError('missing/foreign ownership')
        result = (elem['comment'], float(elem['expires']))
        return (*result, counter) if with_counter else result
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise AdapterError(State.INCOMPATIBLE, str(exc)) from exc


def protected(path, *, directory=False):
    """Require every ancestor and leaf root-owned, non-symlink, non-writable."""
    path = Path(path)
    if not path.is_absolute():
        raise AdapterError(State.REJECTED, 'protected absolute path required')
    for part in [*reversed(path.parents), path]:
        info = part.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise AdapterError(State.REJECTED, 'unprotected deployment path')
    info = path.lstat()
    if directory and not stat.S_ISDIR(info.st_mode):
        raise AdapterError(State.REJECTED, 'protected directory required')
    return path


class Deployment:
    """Future fixed packaging layout; no environment/request backend selector.

    This source cannot pass this gate. Reviewed release closure, trusted config,
    helper supervision and privilege confinement remain mandatory separate work.
    """
    def check(self):
        source = Path(__file__).absolute()
        if not source.is_relative_to(PREFIX) or os.geteuid() != 0:
            raise AdapterError(State.REJECTED, 'DEPLOYMENT_UNAVAILABLE: independently controlled helper required')
        protected(source); protected(PREFIX, directory=True); protected(LIBRARY)
        protected(REGISTRY); protected(NAMESPACE)

    def enrollment(self):
        self.check()
        fd = os.open(REGISTRY, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            raw = os.read(fd, 65537)
            if len(raw) > 65536:
                raise AdapterError(State.REJECTED, 'oversized protected enrollment')
            return contract.Enrollment.model_validate(json.loads(raw, object_pairs_hook=_object))
        finally:
            os.close(fd)


class LinuxNamespace:
    """One-shot single OS thread only. Never restores/falls back to management."""
    def __init__(self, deployment):
        self.deployment = deployment

    @contextmanager
    def enter(self, enrollment):
        self.deployment.check()
        if self.deployment.enrollment() != enrollment:
            raise AdapterError(State.REJECTED, 'protected enrollment mismatch')
        if len(list(Path('/proc/self/task').iterdir())) != 1:
            raise AdapterError(State.REJECTED, 'namespace entry requires a single-thread one-shot helper')
        boot = UUID(Path('/proc/sys/kernel/random/boot_id').read_text().strip())
        if boot != enrollment.namespace.boot:
            raise AdapterError(State.REJECTED, 'wrong boot')
        target = os.open(NAMESPACE, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        current = None
        try:
            current = os.open('/proc/thread-self/ns/net', os.O_RDONLY | os.O_CLOEXEC)
            target_stat = os.fstat(target); current_stat = os.fstat(current)
            pair = (target_stat.st_dev, target_stat.st_ino)
            if fcntl.ioctl(target, NS_GET_NSTYPE) != CLONE_NEWNET:
                raise AdapterError(State.REJECTED, 'not a network namespace')
            if pair != (enrollment.namespace.device, enrollment.namespace.inode):
                raise AdapterError(State.REJECTED, 'replaced namespace')
            management = (enrollment.management_namespace_device, enrollment.management_namespace_inode)
            if pair == management or pair == (current_stat.st_dev, current_stat.st_ino):
                raise AdapterError(State.REJECTED, 'management/current namespace substitution')
            if (current_stat.st_dev, current_stat.st_ino) != management:
                raise AdapterError(State.REJECTED, 'unexpected helper starting namespace')
            os.setns(target, CLONE_NEWNET)
            self.confirm(enrollment)
            # Keep this exact FD open until every transport/context has been freed.
            yield enrollment.namespace
        finally:
            if current is not None:
                os.close(current)
            os.close(target)

    def confirm(self, enrollment):
        current = os.stat('/proc/thread-self/ns/net')
        if (current.st_dev, current.st_ino) != (enrollment.namespace.device, enrollment.namespace.inode):
            raise AdapterError(State.REJECTED, 'namespace entry/instance verification failed')
        if UUID(Path('/proc/sys/kernel/random/boot_id').read_text().strip()) != enrollment.namespace.boot:
            raise AdapterError(State.REJECTED, 'boot changed')

    def state(self, enrollment):
        self.confirm(enrollment)
        def read(name):
            with open('/proc/thread-self/net/' + name, 'rb') as stream:
                raw = stream.read(MAX_OUTPUT + 1)
            if len(raw) > MAX_OUTPUT:
                raise AdapterError(State.INCOMPATIBLE, 'oversized namespace state')
            return raw.decode('ascii').splitlines()
        devices = [line.split(':', 1)[0].strip() for line in read('dev')[2:]]
        # /proc/net/route excludes the local FIB; refuse every main IPv4 route.
        routes = read('route')[1:]
        tcp = [line.split() for line in read('tcp')[1:]]
        tcp6 = [line.split() for line in read('tcp6')[1:]]
        # No extra interfaces means IPv6 link/default routes cannot provide external
        # connectivity. IPv6 action/effect is excluded, not claimed blocked.
        return dict(loopback_only=devices == ['lo'], no_routes=not routes,
                    target_listener=any(x[1] == '0100007F:46A0' and x[3] == '0A' for x in tcp),
                    control_listener=any(x[1] == '0100007F:46A1' and x[3] == '0A' for x in tcp),
                    no_ipv6_target_listener=not any(x[1].endswith(':46A0') and x[3] == '0A' for x in tcp6))


class CtypesLibrary:
    """Actual official C API binding, lazily loaded only after verified setns.

    Synchronous nft_run_cmd_from_buffer has NO cancellable deadline API. A future
    protected supervisor must bound the entire one-shot worker; interruption after
    reservation is UNKNOWN. Clock checks do not interrupt this function.
    """
    def __init__(self, deployment, loader=None):
        deployment.check()
        try:
            self.lib = (loader or ctypes.CDLL)(str(LIBRARY))
        except OSError as exc:
            raise AdapterError(State.INCOMPATIBLE, 'protected native dependency unavailable; no fallback') from exc
        signatures = {
            'nft_ctx_new': (ctypes.c_void_p, [ctypes.c_uint32]),
            'nft_ctx_free': (None, [ctypes.c_void_p]),
            'nft_ctx_input_set_flags': (ctypes.c_uint, [ctypes.c_void_p, ctypes.c_uint]),
            'nft_ctx_output_set_flags': (None, [ctypes.c_void_p, ctypes.c_uint]),
            'nft_ctx_clear_include_paths': (None, [ctypes.c_void_p]),
            'nft_ctx_clear_vars': (None, [ctypes.c_void_p]),
            'nft_ctx_buffer_output': (ctypes.c_int, [ctypes.c_void_p]),
            'nft_ctx_buffer_error': (ctypes.c_int, [ctypes.c_void_p]),
            'nft_ctx_get_output_buffer': (ctypes.c_void_p, [ctypes.c_void_p]),
            'nft_ctx_get_error_buffer': (ctypes.c_void_p, [ctypes.c_void_p]),
            'nft_run_cmd_from_buffer': (ctypes.c_int, [ctypes.c_void_p, ctypes.c_char_p]),
        }
        try:
            for name, (result, args) in signatures.items():
                fn = getattr(self.lib, name); fn.restype = result; fn.argtypes = args
        except AttributeError as exc:
            raise AdapterError(State.INCOMPATIBLE, 'required libnftables C API unavailable') from exc

    @staticmethod
    def buffer(pointer, limit):
        if not pointer:
            return b''
        # Read through terminating NUL, never convert an unbounded c_char_p.
        result = bytearray()
        for i in range(limit + 1):
            byte = ctypes.c_ubyte.from_address(pointer + i).value
            if byte == 0:
                return bytes(result)
            if i == limit:
                raise AdapterError(State.INCOMPATIBLE, 'oversized native buffer')
            result.append(byte)
        raise AssertionError('unreachable')

    def run(self, raw, *, before_command=None):
        if len(raw) > 4096 or b'\x00' in raw:
            raise AdapterError(State.REJECTED, 'invalid internal request size')
        ctx = self.lib.nft_ctx_new(0)
        if not ctx:
            raise AdapterError(State.REJECTED, 'context allocation failed before command')
        attempted = False
        try:
            self.lib.nft_ctx_input_set_flags(ctx, 3)  # NO_DNS | JSON
            self.lib.nft_ctx_output_set_flags(ctx, (1 << 4) | (15 << 7))  # JSON | NUMERIC_ALL
            self.lib.nft_ctx_clear_include_paths(ctx); self.lib.nft_ctx_clear_vars(ctx)
            if self.lib.nft_ctx_buffer_output(ctx) != 0 or self.lib.nft_ctx_buffer_error(ctx) != 0:
                raise AdapterError(State.REJECTED, 'buffer setup failed before command')
            if before_command is not None:
                before_command()
            attempted = True
            code = self.lib.nft_run_cmd_from_buffer(ctx, raw)
            return Reply(code, self.buffer(self.lib.nft_ctx_get_output_buffer(ctx), MAX_OUTPUT),
                         self.buffer(self.lib.nft_ctx_get_error_buffer(ctx), MAX_ERROR))
        except Exception as exc:
            if attempted:
                raise AdapterError(State.UNCERTAIN, 'command entered; response unavailable or invalid') from exc
            raise
        finally:
            self.lib.nft_ctx_free(ctx)


class Session:
    def __init__(self, enrollment, namespace, library, clock, permission):
        self.enrollment = enrollment; self.namespace = namespace; self.library = library; self.clock = clock
        self.entered_namespace = enrollment.namespace; self.entry_verified = True
        self.last_outcome = None
        self.last_rule_counter = None
        self.permission = permission
        self.origin = (auth.valid_time(clock.utc()), clock.monotonic())

    def _preapply(self, request):
        if not isinstance(self.permission, CurrentPermission):
            raise AdapterError(State.REJECTED, 'protected current verifier required for insertion')
        self.permission.validate(request)
        self.namespace.confirm(self.enrollment)
        now = auth.valid_time(self.clock.utc()); mono = self.clock.monotonic()
        delta = (now - self.origin[0]).total_seconds(); elapsed = mono - self.origin[1]
        if not math.isfinite(elapsed) or elapsed < 0 or delta < 0 or abs(delta - elapsed) > 1:
            raise AdapterError(State.REJECTED, 'adapter clock discontinuity')
        if now > request.latest_start_at or now + timedelta(seconds=15) >= request.effect_must_end_before:
            raise AdapterError(State.REJECTED, 'remaining start/cleanup budget exhausted')

    def _call(self, operation, request=None):
        if not self.entry_verified:
            raise AdapterError(State.REJECTED, 'pinned session already closed')
        self.namespace.confirm(self.enrollment)
        raw = document(operation, request)
        try:
            reply = self.library.run(raw, before_command=(lambda: self._preapply(request)) if operation == 'INSERT_ONCE' else None)
            if not isinstance(reply, Reply) or type(reply.returncode) is not int or not isinstance(reply.output, bytes) or not isinstance(reply.diagnostic, bytes):
                raise ValueError('malformed library response')
            if len(reply.output) > MAX_OUTPUT or len(reply.diagnostic) > MAX_ERROR:
                raise ValueError('oversized library response')
            if reply.returncode != 0:
                # C API exposes return status and text, not reliable failure stage.
                # A failed mutation invocation is conservatively uncertain, even
                # if the diagnostic happens to say EEXIST/permission denied.
                state = State.INCOMPATIBLE if operation == 'QUERY' else State.UNCERTAIN
                raise AdapterError(state, reply.diagnostic.decode('utf-8', errors='replace'), reply.returncode)
            if operation != 'QUERY' and reply.output.strip():
                raise ValueError('unexpected mutation output; no ECHO requested')
            return reply.output
        except AdapterError as exc:
            self.last_outcome = exc.outcome
            raise
        except Exception as exc:
            state = State.INCOMPATIBLE if operation == 'QUERY' else State.UNCERTAIN
            self.last_outcome = Outcome(state, 'library response unavailable/invalid')
            raise AdapterError(state, 'library response unavailable/invalid') from exc

    def inspect(self):
        try:
            owner, remaining, counter = parse_table(self._call('QUERY'), with_counter=True)
            self.last_rule_counter = counter
            state = self.namespace.state(self.enrollment)
            value = contract.Snapshot(namespace=self.enrollment.namespace, template_sha256=contract.TEMPLATE_HASH,
                                      element_owner=owner, remaining_seconds=remaining, **state)
            contract.validate_snapshot(value, self.enrollment, applying=False)
        except AdapterError as exc:
            self.last_outcome = exc.outcome
            raise
        except Exception as exc:
            self.last_outcome = Outcome(State.INCOMPATIBLE, 'target state unavailable/incompatible')
            raise AdapterError(State.INCOMPATIBLE, 'target state unavailable/incompatible') from exc
        self.last_outcome = Outcome(State.OWNED if owner else State.ABSENT)
        return value

    def _request(self, request, operation):
        request = contract.ElementRequest.model_validate(request)
        if request.operation != operation or request.namespace != self.enrollment.namespace or request.template != contract.TEMPLATE:
            raise AdapterError(State.REJECTED, 'request does not match pinned enrollment/action')
        return request

    def insert(self, request):
        request = self._request(request, 'INSERT_ONCE')
        if not isinstance(self.permission, CurrentPermission):
            raise AdapterError(State.REJECTED, 'protected current verifier required for insertion')
        self.permission.validate(request)
        before = contract.validate_snapshot(self.inspect(), self.enrollment, applying=True)
        if before.element_owner is not None:
            raise AdapterError(State.REJECTED, 'exclusive insertion conflict; no replace/refresh')
        now = auth.valid_time(self.clock.utc())
        if now > request.latest_start_at or now + timedelta(seconds=15) >= request.effect_must_end_before:
            raise AdapterError(State.REJECTED, 'remaining start/cleanup budget exhausted')
        self.permission.validate(request)
        self._call('INSERT_ONCE', request)
        self.last_outcome = Outcome(State.ACKNOWLEDGED)

    def remove(self, request):
        request = self._request(request, 'REMOVE_ONLY')
        before = self.inspect()
        if before.element_owner is None:
            self.last_outcome = Outcome(State.ABSENT); return
        if before.element_owner != request.owner_key:
            raise AdapterError(State.REJECTED, 'foreign owner; removal forbidden')
        self._call('REMOVE_ONLY', request)
        self.last_outcome = Outcome(State.ACKNOWLEDGED)


class LibnftablesBackend:
    mode = 'REAL_LIBNFTABLES_UNDEPLOYED'

    def __init__(self, *, deployment=None, namespace=None, library_factory=None, clock=None, permission=None):
        self.deployment = deployment or Deployment()
        self.namespace = namespace or LinuxNamespace(self.deployment)
        self.library_factory = library_factory or (lambda: CtypesLibrary(self.deployment))
        self.clock = clock or contract.Clock()
        self.permission = permission

    @contextmanager
    def pinned_session(self, enrollment):
        self.deployment.check()
        enrollment = contract.Enrollment.model_validate(enrollment)
        if self.deployment.enrollment() != enrollment:
            raise AdapterError(State.REJECTED, 'service enrollment mismatch')
        with self.namespace.enter(enrollment) as identity:
            if identity != enrollment.namespace:
                raise AdapterError(State.REJECTED, 'namespace instance mismatch')
            self.namespace.confirm(enrollment)
            # Factory/CDLL/context MUST follow successful entry confirmation.
            library = self.library_factory()
            session = Session(enrollment, self.namespace, library, self.clock, self.permission)
            try:
                yield session
            finally:
                session.entry_verified = False
