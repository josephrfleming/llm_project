"""Separately packaged one-shot helper. Import is inert; intake is never authority.

The application Engine and native adapter are reused. Only the fixed protected
bootstrap can compose a native HelperEngine. All injected modes remain test fakes.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import json
import math
import os
import re
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import sys
import time
from typing import Literal

from pydantic import Field, model_validator
from evidence_first_soc.ir import Typed
from evidence_first_soc.endpoint_v1.adapter import identity
from evidence_first_soc.storage import Store
from . import authorization as auth, lab_tcp as contract, lab_tcp_nftables as nft
from .lab_tcp_lifecycle import Engine, Journal, Receipt, receipt, decode_receipt, receipt_domain

MAX_COMMAND = 65536
TOTAL_SECONDS = 5.0
SHUTDOWN_SECONDS = 1.0
RECEIPT_SECONDS = 1.0
CONFIGURATION = Path('/etc/evidence-first-soc-lab-tcp/configuration.json')
RELEASE = Path('/etc/evidence-first-soc-lab-tcp/release.json')
STATE = Path('/var/lib/evidence-first-soc-lab-tcp/journal')
EVIDENCE = Path('/var/lib/evidence-first-soc-lab-tcp/evidence')
INTERPRETER = nft.PREFIX / 'runtime/bin/python3'
ENTRY = nft.PREFIX / 'lab_tcp_helper.py'


class Command(Typed):
    schema_version: Literal['lab-tcp-helper-command/1']
    operation: Literal['APPLY', 'INSPECT', 'REMOVE', 'DISABLE']
    envelope: contract.Envelope | None = None
    use_key: str | None = Field(default=None, pattern=r'^lab_tcp_use_[0-9a-f]{64}$')

    @model_validator(mode='after')
    def closed(self):
        if self.operation == 'APPLY':
            if self.envelope is None or self.use_key is not None:
                raise ValueError('APPLY requires only the existing exact action envelope')
        elif self.operation in ('INSPECT', 'REMOVE'):
            if self.envelope is not None or self.use_key is None:
                raise ValueError('recovery requires only a consumed use_key')
        elif self.envelope is not None or self.use_key is not None:
            raise ValueError('DISABLE has no parameters')
        return self


def strict_json(raw):
    return json.loads(raw, object_pairs_hook=nft._object,
                      parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))


def parse_command(raw: bytes):
    if type(raw) is not bytes or len(raw) > MAX_COMMAND:
        raise ValueError('command must be bytes, at most 65536 bytes')
    try:
        body = strict_json(raw)
        if not isinstance(body, dict): raise ValueError('command object required')
        # Even explicitly null inactive fields are not part of a verb's intake.
        fields = {'schema_version', 'operation'}
        if body.get('operation') == 'APPLY': fields.add('envelope')
        elif body.get('operation') in ('INSPECT', 'REMOVE'): fields.add('use_key')
        if set(body) != fields: raise ValueError('closed operation fields required')
        return Command.model_validate(body)
    except (RecursionError, UnicodeError) as exc:
        raise ValueError('invalid command encoding/depth') from exc


@dataclass(frozen=True)
class Budget:
    deadline: float
    monotonic: object = time.monotonic

    @classmethod
    def start(cls, monotonic=time.monotonic):
        return cls(monotonic() + TOTAL_SECONDS, monotonic)

    def remaining(self, reserve=0.0):
        now = self.monotonic()
        if not math.isfinite(now) or not math.isfinite(self.deadline):
            raise ValueError('invalid absolute budget')
        return max(0.0, self.deadline - now - reserve)

    def check(self, reserve=0.0):
        if self.remaining(reserve) <= 0: raise TimeoutError('absolute helper budget exhausted')


def protected_read(path, limit=MAX_COMMAND):
    """Check parents and opened inode; do not follow a leaf or accept FIFO/device."""
    nft.protected(path)
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('unprotected regular configuration required')
        if info.st_size < 0 or info.st_size > limit: raise ValueError('invalid protected file size')
        chunks = bytearray()
        while len(chunks) <= limit:
            part = os.read(fd, min(16384, limit + 1 - len(chunks)))
            if not part: break
            chunks.extend(part)
        if len(chunks) > limit: raise ValueError('oversized protected file')
        return bytes(chunks)
    finally:
        os.close(fd)


class ProtectedDeployment(nft.Deployment):
    """Fixed, root-controlled release closure, independently provisioned elsewhere.

    The checked-in packaging manifests are OFFLINE_ONLY and cannot pass this gate.
    No checkout, editable venv, environment trust root or caller flag is accepted.
    """
    def check(self):
        if (os.geteuid() != 0 or not Path(__file__).absolute().is_relative_to(nft.PREFIX)
                or Path(sys.executable).absolute() != INTERPRETER
                or not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode):
            raise ValueError('DEPLOYMENT_UNAVAILABLE: protected isolated one-shot release required')
        nft.protected(nft.PREFIX, directory=True)
        release = strict_json(protected_read(RELEASE))
        if (set(release) != {'schema_version', 'qualification', 'native_version', 'json_schema', 'files'}
                or release['schema_version'] != 'lab-tcp-helper-release/1'
                or release['qualification'] != 'INDEPENDENT_NATIVE_QUALIFICATION_COMPLETE'
                or release['native_version'] != '1.1.3' or type(release['json_schema']) is not int
                or release['json_schema'] != 1 or not isinstance(release['files'], dict)):
            raise ValueError('unqualified protected release')
        files = release['files']
        if not files or len(files) > 8192: raise ValueError('bounded release closure required')
        actual = set()
        for root, dirs, names in os.walk(nft.PREFIX, followlinks=False):
            nft.protected(Path(root), directory=True)
            for name in dirs: nft.protected(Path(root) / name, directory=True)
            for name in names:
                path = Path(root) / name
                relative = str(path.relative_to(nft.PREFIX))
                actual.add(relative)
                digest = files.get(relative)
                if not isinstance(digest, str) or len(digest) != 64:
                    raise ValueError('missing release file digest')
                if auth.sha(protected_read(path, 128 * 1024 * 1024)) != digest:
                    raise ValueError('release closure digest mismatch')
        if actual != set(files) or not {'lab_tcp_helper.py', 'runtime/bin/python3', 'lib/libnftables.so.1'} <= actual:
            raise ValueError('incomplete/extra release closure')
        for entry in sys.path:
            if not entry or not Path(entry).is_absolute() or not Path(entry).is_relative_to(nft.PREFIX):
                raise ValueError('unprotected import search path')
        for module in tuple(sys.modules.values()):
            source = getattr(module, '__file__', None)
            if source and not Path(source).absolute().is_relative_to(nft.PREFIX):
                raise ValueError('module outside protected release')
        nft.protected(nft.NAMESPACE)
        nft.protected(STATE, directory=True)
        nft.protected(STATE / 'lock'); nft.protected(STATE / 'journal.sqlite')

    def enrollment(self):
        self.check()
        return contract.Enrollment.model_validate(strict_json(protected_read(nft.REGISTRY)))

    def configuration(self):
        self.check()
        value = contract.Configuration.model_validate(strict_json(protected_read(CONFIGURATION)))
        if value.enrollment != self.enrollment(): raise ValueError('independent enrollment mismatch')
        return value

    def evidence_store(self):
        self.check()
        nft.protected(EVIDENCE, directory=True)
        for root, dirs, files in os.walk(EVIDENCE, followlinks=False):
            nft.protected(Path(root), directory=True)
            for name in dirs: nft.protected(Path(root) / name, directory=True)
            for name in files: nft.protected(Path(root) / name)
        # Existing read-only replay APIs; Store.__init__ would create directories.
        store = object.__new__(Store)
        store.root = EVIDENCE
        return store


class HelperReceipt(Receipt):
    schema_version: Literal['lab-tcp-helper-receipt/1'] = 'lab-tcp-helper-receipt/1'
    backend: Literal['TEST_DOUBLE', 'LIBNFTABLES_1_1_3']
    actual_kernel_application: Literal['UNVERIFIED', 'NOT_ATTEMPTED', 'ACKNOWLEDGED_AND_READ_BACK',
                                       'UNCERTAIN', 'OWNED_OBSERVED']
    enforcement_state: Literal['NOT_EXECUTED', 'ACKNOWLEDGED', 'UNCERTAIN']
    system_change: bool | None
    removal_state: Literal['NOT_REQUESTED', 'SIMULATED', 'OWNED_ELEMENT_ABSENT', 'UNCONFIRMED'] = 'NOT_REQUESTED'
    independent_connection_effect: Literal['NOT_TESTED'] = 'NOT_TESTED'

    @model_validator(mode='after')
    def truthful(self):
        if self.backend == 'TEST_DOUBLE' and (self.actual_kernel_application != 'UNVERIFIED'
                or self.system_change is not False or self.enforcement_state != 'NOT_EXECUTED'
                or self.removal_state not in ('NOT_REQUESTED', 'SIMULATED', 'UNCONFIRMED')):
            raise ValueError('fake results cannot claim a kernel action or removal')
        if self.backend == 'LIBNFTABLES_1_1_3':
            expected = {'NOT_ATTEMPTED': ('NOT_EXECUTED', False),
                        'ACKNOWLEDGED_AND_READ_BACK': ('ACKNOWLEDGED', True),
                        'OWNED_OBSERVED': ('UNCERTAIN', None), 'UNCERTAIN': ('UNCERTAIN', None)}
            if self.actual_kernel_application not in expected or (self.enforcement_state, self.system_change) != expected[self.actual_kernel_application]:
                raise ValueError('inconsistent native application facts')
        expected_removal = ('SIMULATED' if self.backend == 'TEST_DOUBLE' else 'OWNED_ELEMENT_ABSENT') if self.state == 'RESTORED' else ('UNCONFIRMED' if self.state == 'RESTORATION_UNCONFIRMED' else 'NOT_REQUESTED')
        if self.removal_state != expected_removal:
            raise ValueError('contradictory removal outcome')
        if self.backend == 'LIBNFTABLES_1_1_3':
            application = ('NOT_ATTEMPTED' if self.state == 'REFUSED' else
                           'ACKNOWLEDGED_AND_READ_BACK' if self.state == 'APPLIED' else
                           'OWNED_OBSERVED' if self.state == 'RECOVERED_ACTIVE' else 'UNCERTAIN')
            if self.actual_kernel_application != application:
                raise ValueError('contradictory lifecycle/application outcome')
        return self


class HelperEngine(Engine):
    """Receipt/version and deployment composition; no second action lifecycle."""
    def validate_backend(self, backend):
        if backend.mode == 'TEST_DOUBLE': return super().validate_backend(backend)
        if (type(backend) is not nft.LibnftablesBackend
                or type(backend.deployment) is not ProtectedDeployment):
            raise ValueError('DEPLOYMENT_UNAVAILABLE: protected native composition required')
        backend.deployment.check()

    def application_failure_state(self, error, insertion_returned):
        if (self.backend.mode != 'TEST_DOUBLE' and not insertion_returned
                and isinstance(error, nft.AdapterError) and error.outcome.state == nft.State.REJECTED):
            return 'REFUSED'
        return 'UNKNOWN'

    def make_receipt(self, value, state, reason, now, **kwargs):
        old = receipt(value, state, reason, now, **kwargs).model_dump(mode='json')
        fake = self.backend.mode == 'TEST_DOUBLE'
        application = 'UNVERIFIED' if fake else 'NOT_ATTEMPTED' if state == 'REFUSED' else (
            'ACKNOWLEDGED_AND_READ_BACK' if state == 'APPLIED' else
            'OWNED_OBSERVED' if state == 'RECOVERED_ACTIVE' else 'UNCERTAIN')
        removal = 'SIMULATED' if fake and state == 'RESTORED' else (
            'OWNED_ELEMENT_ABSENT' if not fake and state == 'RESTORED' else
            'UNCONFIRMED' if state == 'RESTORATION_UNCONFIRMED' else 'NOT_REQUESTED')
        if state == 'APPLIED': reason = 'injected application readback' if fake else 'library acknowledgement and owned element readback; connection effect NOT_TESTED'
        old.update(schema_version='lab-tcp-helper-receipt/1', receipt_id='', reason=reason,
                   backend='TEST_DOUBLE' if fake else 'LIBNFTABLES_1_1_3',
                   actual_kernel_application=application, removal_state=removal,
                   enforcement_state='NOT_EXECUTED' if fake or application == 'NOT_ATTEMPTED' else
                       'ACKNOWLEDGED' if application == 'ACKNOWLEDGED_AND_READ_BACK' else 'UNCERTAIN',
                   system_change=False if fake or application == 'NOT_ATTEMPTED' else
                       True if application == 'ACKNOWLEDGED_AND_READ_BACK' else None)
        result = HelperReceipt.model_validate(old)
        return result.model_copy(update={'receipt_id': identity('lab_tcp_helper_receipt', result.model_dump(mode='json', exclude={'receipt_id'}))})

    def advance(self, db, record, state, reason, verification=None, details=None):
        # Removal does not rewrite the independently recorded application history.
        previous = self.journal.result(db, record)
        details = dict(details or {})
        details['prior_receipt_schema_version'] = previous.schema_version
        if isinstance(previous, HelperReceipt):
            details['previous_kernel_application'] = previous.actual_kernel_application
        return super().advance(db, record, state, reason, verification, details)

    def explain(self, result):
        value = decode_receipt(result.model_dump(mode='json') if hasattr(result, 'model_dump') else result)
        if not isinstance(value, HelperReceipt): return super().explain(value)
        return dict(receipt=value.model_dump(mode='json'), application=value.state,
                    kernel_application=value.actual_kernel_application, denial='NOT_TESTED', restoration='NOT_TESTED',
                    limitations=['Connection effect NOT_TESTED; no hard real-time guarantee.',
                                 'Consumed uncertainty requires reconciliation; never reinsert.'])


class DisableAcknowledgement(Typed):
    schema_version: Literal['lab-tcp-helper-disable-ack/1'] = 'lab-tcp-helper-disable-ack/1'
    acknowledgement_id: str
    disabled: Literal[True] = True
    journal_sha256: str = Field(pattern=auth.HASH)
    receipt_ids: tuple[str, ...]


def dispatch(command, engine):
    if command.operation == 'APPLY': return [engine.apply(command.envelope)]
    if command.operation in ('INSPECT', 'REMOVE'):
        result = engine.recover(command.use_key, remove=command.operation == 'REMOVE')
        if result.use_key is None and result.state == 'UNKNOWN':
            # A missing/unavailable reservation still binds the requested recovery key.
            result = result.model_copy(update={'use_key': command.use_key})
            result = result.model_copy(update={'receipt_id': identity(receipt_domain(result),
                result.model_dump(mode='json', exclude={'receipt_id'}))})
        return [result]
    if command.operation == 'DISABLE':
        results = engine.emergency_disable()
        with engine.journal.locked() as db:
            if db.execute('SELECT disabled FROM metadata').fetchone()[0] != 1:
                raise ValueError('disable latch not verified')
            acknowledgement = DisableAcknowledgement(acknowledgement_id='',
                journal_sha256=engine.journal.digest(db), receipt_ids=tuple(r.receipt_id for r in results))
            acknowledgement = acknowledgement.model_copy(update={'acknowledgement_id': identity(
                'lab_tcp_helper_disable_ack', acknowledgement.model_dump(mode='json', exclude={'acknowledgement_id'}))})
        return dict(lifecycle_receipts=results, disable_acknowledgement=acknowledgement)
    raise ValueError('closed operation required')


def encode_worker_result(result):
    # Canonical signing/encoding is deliberately unchanged, including old /1 IDs.
    if isinstance(result, list):
        return auth.encoded([r.model_dump(mode='json') for r in result])
    return auth.encoded(dict(lifecycle_receipts=[r.model_dump(mode='json') for r in result['lifecycle_receipts']],
                            disable_acknowledgement=result['disable_acknowledgement'].model_dump(mode='json')))


def worker(raw, budget, *, deployment=None):
    """Privileged child only; current protected verification occurs in Engine and adapter."""
    budget.check()
    command = parse_command(raw)
    deployment = deployment or ProtectedDeployment()
    deployment.check()
    configuration = deployment.configuration
    store = deployment.evidence_store()
    clock = contract.Clock()
    permission = nft.CurrentPermission(command.envelope, configuration, store, clock) if command.operation == 'APPLY' else None
    backend = nft.LibnftablesBackend(deployment=deployment, clock=clock, permission=permission)
    journal = Journal(STATE, remaining=budget.remaining)
    engine = HelperEngine(journal, configuration, backend, store, clock=clock,
                          checkpoint=lambda name: budget.check())
    budget.check()
    return dispatch(command, engine)


class SupervisionReceipt(Typed):
    schema_version: Literal['lab-tcp-helper-supervision/1'] = 'lab-tcp-helper-supervision/1'
    command_sha256: str = Field(pattern=auth.HASH)
    operation: Literal['APPLY', 'INSPECT', 'REMOVE', 'DISABLE'] | None
    state: Literal['COMPLETE', 'OUTCOME_UNCERTAIN', 'REFUSED_BEFORE_WORKER']
    worker_stopped: bool
    lifecycle_receipts: tuple[HelperReceipt | Receipt, ...] = ()
    disable_acknowledgement: DisableAcknowledgement | None = None
    reason: str
    process_evidence: dict = Field(default_factory=dict)
    independent_connection_effect: Literal['NOT_TESTED'] = 'NOT_TESTED'
    reservation_status: Literal['SEE_DURABLE_JOURNAL', 'NOT_CHECKED'] = 'NOT_CHECKED'
    retry_application: Literal[False] = False


class Process:
    """Fixed one-shot session. Capture bytes and verify only our owned group.

    Clock checks bound controllable waits; they cannot interrupt arbitrary syscalls.
    A direct return/reap or successful signal request never proves group absence.
    """
    def __init__(self, raw, budget):
        self.budget = budget
        self.output = bytearray(); self.error = bytearray()
        self.output_truncated = False; self.error_truncated = False
        self.phase = 'STARTED'; self.group_status = 'UNKNOWN'
        self.direct_reaped = False; self.signal_requests = []
        self.cleanup_end = None
        self.packet = auth.encoded({'deadline': budget.deadline - SHUTDOWN_SECONDS - RECEIPT_SECONDS,
                                    'raw_hex': raw.hex()})
        self.child = subprocess.Popen([str(INTERPRETER), '-I', '-S', '-B', str(ENTRY), '--worker'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={'LANG': 'C', 'LC_ALL': 'C', 'PATH': '/nonexistent', 'PYTHONDONTWRITEBYTECODE': '1'},
            cwd=str(nft.PREFIX), close_fds=True, start_new_session=True)
        self.group = self.child.pid
        try:
            self.owned = self.group > 1 and os.getpgid(self.child.pid) == self.group and os.getsid(self.child.pid) == self.group
        except OSError:
            self.owned = False

    def _capture(self, pipe, part):
        target, cap, flag = (self.output, MAX_COMMAND, 'output_truncated') if pipe is self.child.stdout else (self.error, nft.MAX_ERROR, 'error_truncated')
        available = cap - len(target)
        target.extend(part[:available])
        if len(part) > available:
            setattr(self, flag, True)
            raise ValueError('oversized worker output/diagnostic')

    def receive(self, timeout):
        self.phase = 'RECEIVING'
        end = min(self.budget.deadline - SHUTDOWN_SECONDS - RECEIPT_SECONDS,
                  self.budget.monotonic() + timeout)
        pending = memoryview(self.packet)
        with selectors.DefaultSelector() as selector:
            for pipe, event in [(self.child.stdin, selectors.EVENT_WRITE),
                                (self.child.stdout, selectors.EVENT_READ), (self.child.stderr, selectors.EVENT_READ)]:
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, event)
            while selector.get_map():
                left = end - self.budget.monotonic()
                if left <= 0: raise TimeoutError('worker validation/native/receipt budget exhausted')
                for key, events in selector.select(left):
                    pipe = key.fileobj
                    if pipe is self.child.stdin:
                        try: count = os.write(pipe.fileno(), pending[:16384])
                        except BrokenPipeError: count = len(pending)
                        pending = pending[count:]
                        if not pending: selector.unregister(pipe); pipe.close()
                    else:
                        part = os.read(pipe.fileno(), 4096)
                        self._capture(pipe, part)
                        if not part: selector.unregister(pipe); pipe.close()
        self.child.wait(timeout=max(0, end - self.budget.monotonic()))
        self.direct_reaped = True
        self.phase = 'RETURNED'
        if self.child.returncode != 0: raise ValueError('worker failed; application cannot be inferred')
        return bytes(self.output)

    def _group_probe(self):
        if not self.owned: return 'UNKNOWN'
        try:
            # If the leader still exists, ensure neither session nor group changed.
            try:
                if os.getpgid(self.child.pid) != self.group or os.getsid(self.child.pid) != self.group:
                    self.owned = False
                    return 'UNKNOWN'
            except ProcessLookupError:
                pass  # Leader exit alone does not imply group exit.
            os.killpg(self.group, 0)
            return 'PRESENT'
        except ProcessLookupError: return 'GONE'
        except OSError: return 'UNKNOWN'

    def _drain(self, end):
        # Nonblocking available bytes only, under the original cleanup deadline.
        for pipe in (self.child.stdout, self.child.stderr):
            if pipe is None or getattr(pipe, 'closed', False): continue
            try:
                os.set_blocking(pipe.fileno(), False)
                while self.budget.monotonic() < end:
                    part = os.read(pipe.fileno(), 4096)
                    if not part: break
                    self._capture(pipe, part)
            except (OSError, ValueError):
                pass

    def stop(self, timeout):
        now = self.budget.monotonic()
        proposed = min(self.budget.deadline - RECEIPT_SECONDS, now + max(0, timeout))
        self.cleanup_end = proposed if self.cleanup_end is None else min(self.cleanup_end, proposed)
        end = self.cleanup_end
        try:
            self.group_status = self._group_probe()
            if self.group_status == 'PRESENT' and self.budget.monotonic() < end:
                try:
                    os.killpg(self.group, signal.SIGKILL)
                    self.signal_requests.append('KILL_REQUESTED')
                except ProcessLookupError: self.signal_requests.append('KILL_GROUP_ABSENT')
                except OSError: self.signal_requests.append('KILL_REQUEST_UNKNOWN')
            while self.group_status == 'PRESENT' and self.budget.monotonic() < end:
                self._drain(end)
                self.group_status = self._group_probe()
                if self.group_status == 'PRESENT':
                    time.sleep(min(0.01, max(0, end - self.budget.monotonic())))
            try:
                self.child.wait(timeout=max(0, end - self.budget.monotonic()))
                self.direct_reaped = True
            except (OSError, subprocess.TimeoutExpired): pass
            self._drain(end)
            self.group_status = self._group_probe()
            return self.direct_reaped and self.group_status == 'GONE'
        finally:
            for pipe in (self.child.stdin, self.child.stdout, self.child.stderr):
                if pipe is not None:
                    try: pipe.close()
                    except OSError: pass

    def evidence(self):
        # Hex is lossless even for malformed UTF-8; explicit retention truncation.
        return dict(phase=self.phase, stdout_hex=bytes(self.output[:8192]).hex(),
            stderr_hex=bytes(self.error[:4096]).hex(),
            stdout_truncated=self.output_truncated or len(self.output) > 8192,
            stderr_truncated=self.error_truncated or len(self.error) > 4096,
            returncode=self.child.returncode, direct_reaped=self.direct_reaped,
            group_status=self.group_status, owned_group_verified=self.owned,
            signal_requests=self.signal_requests)


def validate_results(command, result):
    acknowledgement = None
    if command.operation == 'DISABLE':
        if not isinstance(result, dict) or set(result) != {'lifecycle_receipts', 'disable_acknowledgement'}:
            raise ValueError('explicit verified disable acknowledgement required')
        acknowledgement = DisableAcknowledgement.model_validate(result['disable_acknowledgement'])
        if identity('lab_tcp_helper_disable_ack', acknowledgement.model_dump(mode='json', exclude={'acknowledgement_id'})) != acknowledgement.acknowledgement_id:
            raise ValueError('disable acknowledgement identity mismatch')
        result = result['lifecycle_receipts']
    if not isinstance(result, list) or len(result) > 1024:
        raise ValueError('bounded receipt list required')
    if command.operation != 'DISABLE' and len(result) != 1:
        raise ValueError('operation requires exactly one bound outcome')
    results = tuple(decode_receipt(value) for value in result)
    allowed = dict(APPLY={'REFUSED', 'APPLIED', 'UNKNOWN', 'UNKNOWN_CONFLICT', 'RECOVERED_ACTIVE',
                         'NO_ACTIVE_BLOCK', 'RESTORED', 'RESTORATION_UNCONFIRMED', 'BOOT_CHANGED'},
                   INSPECT={'UNKNOWN', 'UNKNOWN_CONFLICT', 'RECOVERED_ACTIVE', 'NO_ACTIVE_BLOCK', 'BOOT_CHANGED'},
                   REMOVE={'UNKNOWN', 'UNKNOWN_CONFLICT', 'NO_ACTIVE_BLOCK', 'RESTORED', 'RESTORATION_UNCONFIRMED', 'BOOT_CHANGED'},
                   DISABLE={'UNKNOWN', 'UNKNOWN_CONFLICT', 'NO_ACTIVE_BLOCK', 'RESTORED', 'RESTORATION_UNCONFIRMED', 'BOOT_CHANGED'})
    keys = set(); ids = set()
    for value in results:
        if value.state not in allowed[command.operation]: raise ValueError('incompatible operation outcome')
        if value.use_key is None or re.fullmatch(r'lab_tcp_use_[0-9a-f]{64}', value.use_key) is None:
            raise ValueError('invalid outcome use_key')
        if value.input_sha256 is not None and re.fullmatch(auth.HASH, value.input_sha256) is None:
            raise ValueError('invalid outcome input digest')
        if value.sequence < 0 or (value.sequence == 0) != (value.previous_receipt_sha256 is None):
            raise ValueError('inconsistent receipt chain')
        if value.previous_receipt_sha256 is not None and re.fullmatch(auth.HASH, value.previous_receipt_sha256) is None:
            raise ValueError('invalid prior receipt digest')
        if identity(receipt_domain(value), value.model_dump(mode='json', exclude={'receipt_id'})) != value.receipt_id:
            raise ValueError('worker receipt identity mismatch')
        if value.receipt_id in ids or value.use_key in keys: raise ValueError('duplicate worker outcome')
        ids.add(value.receipt_id); keys.add(value.use_key)
        if command.operation == 'APPLY' and (value.use_key != contract.key_for(command.envelope)
                or value.input_sha256 != auth.sha(auth.encoded(command.envelope))
                or value.authorization_id != command.envelope.authorization_id
                or value.proposal_id != command.envelope.request.proposal.proposal_id):
            raise ValueError('worker receipt does not bind exact input')
        if command.operation in ('INSPECT', 'REMOVE') and value.use_key != command.use_key:
            raise ValueError('worker receipt use_key mismatch')
        if command.operation != 'APPLY':
            if value.use_key is None: raise ValueError('unbound recovery outcome')
            if value.input_sha256 is None:
                if value.state != 'UNKNOWN' or value.authorization_id is not None or value.proposal_id is not None or value.sequence != 0:
                    raise ValueError('incomplete recovery input binding')
            elif value.authorization_id is None or value.proposal_id is None:
                raise ValueError('incomplete recovery input binding')
    if acknowledgement is not None and acknowledgement.receipt_ids != tuple(r.receipt_id for r in results):
        raise ValueError('disable acknowledgement receipt set mismatch')
    return results, acknowledgement


def supervise(raw, budget, *, process_factory=Process, deployment=None):
    digest = auth.sha(raw)
    process = None; command = None
    def finish(state, reason, stopped, results=(), acknowledgement=None):
        value = SupervisionReceipt(command_sha256=digest, operation=command.operation if command is not None else None,
            state=state, worker_stopped=stopped, lifecycle_receipts=results,
            disable_acknowledgement=acknowledgement, reason=reason[:nft.MAX_ERROR],
            process_evidence=process.evidence() if process is not None and hasattr(process, 'evidence') else {},
            reservation_status='SEE_DURABLE_JOURNAL' if process is not None else 'NOT_CHECKED')
        if len(auth.encoded(value)) > MAX_COMMAND:
            value = value.model_copy(update={'state': 'OUTCOME_UNCERTAIN', 'lifecycle_receipts': (),
                'disable_acknowledgement': None, 'reason': 'validated reply exceeds delivery bound'})
        return value
    try:
        command = parse_command(raw)
        budget.check(SHUTDOWN_SECONDS + RECEIPT_SECONDS)
        (deployment or ProtectedDeployment()).check()
        budget.check(SHUTDOWN_SECONDS + RECEIPT_SECONDS)
        process = process_factory(raw, budget)
        result = strict_json(process.receive(budget.remaining(SHUTDOWN_SECONDS + RECEIPT_SECONDS)))
        results, acknowledgement = validate_results(command, result)
        stopped = process.stop(budget.remaining(RECEIPT_SECONDS))
        if not stopped: raise TimeoutError('owned worker group shutdown unconfirmed')
        return finish('COMPLETE', 'worker exited with validated lifecycle outcomes; effect NOT_TESTED', True, results, acknowledgement)
    except Exception as exc:
        stopped = process is None
        if process is not None:
            try: stopped = process.stop(budget.remaining(RECEIPT_SECONDS))
            except Exception: stopped = False
        return finish('OUTCOME_UNCERTAIN' if process is not None else 'REFUSED_BEFORE_WORKER',
                      str(exc) or type(exc).__name__, stopped)


def bounded_read(fd, budget, limit):
    os.set_blocking(fd, False)
    result = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(fd, selectors.EVENT_READ)
        while True:
            budget.check()
            if not selector.select(budget.remaining()): raise TimeoutError('intake budget exhausted')
            chunk = os.read(fd, min(16384, limit + 1 - len(result)))
            if not chunk: return bytes(result)
            result.extend(chunk)
            if len(result) > limit: raise ValueError('oversized intake')


def bounded_write(fd, raw, budget):
    if len(raw) > MAX_COMMAND: raise ValueError('oversized helper receipt')
    os.set_blocking(fd, False)
    pending = memoryview(raw)
    with selectors.DefaultSelector() as selector:
        selector.register(fd, selectors.EVENT_WRITE)
        while pending:
            budget.check()
            if not selector.select(budget.remaining()): raise TimeoutError('receipt delivery budget exhausted')
            pending = pending[os.write(fd, pending[:16384]):]


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    budget = Budget.start()
    deployment = ProtectedDeployment()
    deployment.check()
    if args == ['--worker']:
        import resource
        # Fixed child-only resource limits; no keys, mounts or deployment setup.
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024**2, 512 * 1024**2))
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
        packet = strict_json(bounded_read(0, budget, 2 * MAX_COMMAND + 512))
        if set(packet) != {'deadline', 'raw_hex'} or type(packet['deadline']) not in (float, int):
            raise ValueError('invalid internal budget packet')
        deadline = packet['deadline']
        if not math.isfinite(deadline) or deadline > budget.deadline:
            raise ValueError('invalid inherited absolute deadline')
        budget = Budget(deadline)
        result = worker(bytes.fromhex(packet['raw_hex']), budget, deployment=deployment)
        bounded_write(1, encode_worker_result(result), budget)
    elif not args:
        raw = bounded_read(0, Budget(budget.deadline - SHUTDOWN_SECONDS - RECEIPT_SECONDS), MAX_COMMAND)
        result = supervise(raw, budget, deployment=deployment)
        bounded_write(1, auth.encoded(result), budget)
    else:
        raise ValueError('no caller argv/config/backend options are supported')
    return 0
