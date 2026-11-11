"""Durable one-action lifecycle, executable only with injected test doubles.

SQLite EXTRA/rollback-journal transactions are a bounded reservation/recovery journal, not another
case store. flock spans the reservation commit, backend interval and receipt commit.
Missing/corrupt state is never implicitly initialized or treated as permission.
"""
from contextlib import contextmanager
from pathlib import Path
import fcntl
import math
import os
import sqlite3
import stat
import time

from . import authorization as auth
from . import lab_tcp as contract
from evidence_first_soc.endpoint_v1.adapter import identity, strict_object
from evidence_first_soc.ir import Typed
from pydantic import AwareDatetime
from typing import Literal


class Receipt(Typed):
    schema_version: Literal['lab-tcp-receipt/1'] = 'lab-tcp-receipt/1'
    receipt_id: str
    use_key: str | None
    authorization_id: str | None
    proposal_id: str | None
    state: Literal['REFUSED', 'RESERVED', 'APPLIED', 'UNKNOWN', 'UNKNOWN_CONFLICT', 'RECOVERED_ACTIVE',
                   'NO_ACTIVE_BLOCK', 'RESTORED', 'RESTORATION_UNCONFIRMED', 'BOOT_CHANGED']
    reason: str
    backend: Literal['TEST_DOUBLE'] = 'TEST_DOUBLE'
    actual_kernel_application: Literal['UNVERIFIED'] = 'UNVERIFIED'
    intended_denial_observed: Literal['NOT_TESTED'] = 'NOT_TESTED'
    connection_restoration: Literal['NOT_TESTED'] = 'NOT_TESTED'
    enforcement_state: Literal['NOT_EXECUTED'] = 'NOT_EXECUTED'
    system_change: Literal[False] = False
    verification: contract.Verification | None = None
    observed_at: AwareDatetime
    input_sha256: str | None
    sequence: int = 0
    previous_receipt_sha256: str | None = None
    details: dict

    def __bool__(self):
        raise TypeError('Inspect receipt.state explicitly')


def receipt(value, state, reason, now, *, verification=None, sequence=0, previous=None, details=None):
    body = dict(use_key=contract.key_for(value) if value else None,
                authorization_id=value.authorization_id if value else None,
                proposal_id=value.request.proposal.proposal_id if value else None,
                state=state, reason=reason, observed_at=now, verification=verification,
                input_sha256=auth.sha(auth.encoded(value)) if value else None,
                sequence=sequence, previous_receipt_sha256=previous, details=details or {})
    preliminary = Receipt(receipt_id='', **body)
    return preliminary.model_copy(update={'receipt_id':identity('lab_tcp_receipt', preliminary.model_dump(mode='json', exclude={'receipt_id'}))})


def decode_receipt(value):
    # Version dispatch preserves the exact historical /1 model and identity.
    if value.get('schema_version') == 'lab-tcp-helper-receipt/1':
        from .lab_tcp_helper import HelperReceipt
        return HelperReceipt.model_validate(value)
    return Receipt.model_validate(value)


def receipt_domain(value):
    return 'lab_tcp_helper_receipt' if value.schema_version == 'lab-tcp-helper-receipt/1' else 'lab_tcp_receipt'


class Journal:
    """Protected path is constructor configuration, never a field from an envelope.

    Explicit initialize() is for offline fixture/admin provisioning only. It cannot
    recover a lost ledger. Service deployment must additionally enforce ownership,
    durable storage, pinned parent paths and journal backups; not provided here.
    """
    def __init__(self, root, *, remaining=None):
        self.root = Path(root)
        self.remaining = remaining

    @staticmethod
    def initialize(root):
        root = Path(root)
        root.mkdir(mode=0o700, exist_ok=False)
        fd=os.open(root/'lock',os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.fsync(fd);os.close(fd)
        db=sqlite3.connect(root/'journal.sqlite')
        try:
            db.execute('PRAGMA journal_mode=DELETE')
            db.execute('PRAGMA synchronous=EXTRA')
            db.execute('CREATE TABLE operations (use_key TEXT PRIMARY KEY, body BLOB NOT NULL, hash TEXT NOT NULL)')
            db.execute('CREATE TABLE receipts (id TEXT PRIMARY KEY, body BLOB NOT NULL, hash TEXT NOT NULL)')
            db.execute('CREATE TABLE metadata (id INTEGER PRIMARY KEY CHECK(id=1), disabled INTEGER NOT NULL, digest TEXT NOT NULL)')
            db.execute('INSERT INTO metadata VALUES(1,0,?)',(auth.sha(auth.encoded(dict(operations=[],receipts=[],disabled=False))),))
            db.commit()
        finally: db.close()
        (root/'journal.sqlite').chmod(0o600)
        fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
        return Journal(root)

    @contextmanager
    def locked(self):
        # No creation on this path. Parent/root trust is a deployment prerequisite.
        if self.root.is_symlink() or not self.root.is_dir():raise ValueError('journal directory unavailable')
        lock=os.open(self.root/'lock',os.O_RDWR|os.O_NOFOLLOW)
        try:
            if not stat.S_ISREG(os.fstat(lock).st_mode):raise ValueError('invalid lock object')
            if self.remaining is None:
                fcntl.flock(lock,fcntl.LOCK_EX)
            else:
                while True:
                    left = self.remaining()
                    if left <= 0: raise TimeoutError('journal lock budget exhausted')
                    try:
                        fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        time.sleep(min(0.01, left))
            path=self.root/'journal.sqlite'
            if path.is_symlink() or not path.is_file():raise ValueError('reservation state unavailable')
            timeout = 5 if self.remaining is None else max(0, min(5, self.remaining()))
            db=sqlite3.connect(path.resolve().as_uri()+'?mode=rw',uri=True,timeout=timeout)
            try:
                db.execute('PRAGMA journal_mode=DELETE')
                db.execute('PRAGMA synchronous=EXTRA')
                if db.execute('PRAGMA integrity_check').fetchone()[0]!='ok':raise ValueError('reservation state corrupt')
                self.validate(db)
                yield db
            finally:db.close()
        finally:
            os.close(lock)

    @staticmethod
    def digest(db):
        return auth.sha(auth.encoded(dict(operations=db.execute('SELECT use_key,hash FROM operations ORDER BY use_key').fetchall(),
                   receipts=db.execute('SELECT id,hash FROM receipts ORDER BY id').fetchall(),
                   disabled=bool(db.execute('SELECT disabled FROM metadata WHERE id=1').fetchone()[0]))))

    @classmethod
    def validate(cls,db):
        for table,keyfield in [('operations','use_key'),('receipts','id')]:
            for key,raw,digest in db.execute(f'SELECT {keyfield},body,hash FROM {table}'):
                if auth.sha(raw)!=digest or auth.encoded(strict_object(raw))!=raw:raise ValueError('journal content hash mismatch')
                value=strict_object(raw)
                if table=='operations':
                    env=contract.Envelope.model_validate(value['envelope'])
                    if contract.key_for(env)!=key or value['receipt_id'] is None:raise ValueError('invalid reservation identity')
                    stored=db.execute('SELECT body FROM receipts WHERE id=?',(value['receipt_id'],)).fetchone()
                    if stored is None:raise ValueError('missing receipt link')
                    if decode_receipt(strict_object(stored[0])).use_key!=key:raise ValueError('receipt use mismatch')
                else:
                    actual=decode_receipt(value)
                    expected=identity(receipt_domain(actual),actual.model_dump(mode='json',exclude={'receipt_id'}))
                    if actual.receipt_id!=key or key!=expected:raise ValueError('receipt identity mismatch')
        rows=db.execute('SELECT disabled,digest FROM metadata').fetchall()
        if len(rows)!=1 or rows[0][0] not in (0,1) or rows[0][1]!=cls.digest(db):raise ValueError('journal manifest mismatch')

    @classmethod
    def commit(cls,db):
        db.execute('UPDATE metadata SET digest=? WHERE id=1',(cls.digest(db),))
        db.commit()

    @staticmethod
    def operations(db):
        return [strict_object(row[0]) for row in db.execute('SELECT body FROM operations ORDER BY use_key')]

    @staticmethod
    def get(db,key):
        row=db.execute('SELECT body FROM operations WHERE use_key=?',(key,)).fetchone()
        return strict_object(row[0]) if row else None

    @staticmethod
    def result(db,record):
        return decode_receipt(strict_object(db.execute('SELECT body FROM receipts WHERE id=?',(record['receipt_id'],)).fetchone()[0]))

    @classmethod
    def save(cls,db,record,result):
        if db.execute('SELECT count(*) FROM receipts').fetchone()[0]>=8192:
            raise ValueError('bounded receipt journal exhausted; no new application')
        raw=auth.encoded(result)
        db.execute('INSERT INTO receipts(id,body,hash) VALUES(?,?,?)',(result.receipt_id,raw,auth.sha(raw)))
        record=dict(record,state=result.state,receipt_id=result.receipt_id,sequence=result.sequence)
        raw=auth.encoded(record)
        db.execute('INSERT INTO operations VALUES(?,?,?) ON CONFLICT(use_key) DO UPDATE SET body=excluded.body,hash=excluded.hash',
                   (result.use_key,raw,auth.sha(raw)))
        cls.commit(db)
        return result

    @classmethod
    def disable(cls,db):
        db.execute('UPDATE metadata SET disabled=1 WHERE id=1');cls.commit(db)


TERMINAL = {'REFUSED','NO_ACTIVE_BLOCK','RESTORED','BOOT_CHANGED'}


class Engine:
    """Offline core only. No real backend factory, subprocess, setns or netlink.

    Protected config supplier/resolver and pinned-session backend are injected by
    the host, not selected by a request. This source-tree API rejects real modes.
    A future separately reviewed bootstrap must replace this development guard;
    setting a request Boolean or running this project as root cannot enable it.
    """
    def __init__(self,journal,configuration,backend,store,*,clock=None,checkpoint=None):
        self.validate_backend(backend)
        self.journal=journal;self.configuration=configuration;self.backend=backend;self.store=store
        self.clock=clock or contract.Clock();self.checkpoint=checkpoint or (lambda name:None)

    def validate_backend(self, backend):
        if backend.mode!='TEST_DOUBLE':raise ValueError('DEPLOYMENT_UNAVAILABLE: only test-double backend supported')

    def make_receipt(self, *args, **kwargs):
        return receipt(*args, **kwargs)

    def application_failure_state(self, error, insertion_returned):
        # Historical Engine semantics remain conservative.
        return "UNKNOWN"

    def now(self):return auth.valid_time(self.clock.utc())

    def config(self):return contract.Configuration.model_validate(self.configuration())

    def refusal(self,value,state,reason,verification=None):
        return self.make_receipt(value,state,reason,self.now(),verification=verification)

    def advance(self,db,record,state,reason,verification=None,details=None):
        value=contract.Envelope.model_validate(record['envelope'])
        previous=self.journal.result(db,record)
        result=self.make_receipt(value,state,reason,self.now(),verification=verification,sequence=record['sequence']+1,
                       previous=auth.sha(auth.encoded(previous)),details=details)
        self.checkpoint('before_receipt_persistence')
        return self.journal.save(db,record,result)

    def reject_legacy_authorization(self, receipt_path, trusted_legacy_policy, now):
        checked=contract.verify_legacy_scope(receipt_path,trusted_legacy_policy,self.store,now)
        return self.refusal(None,'REFUSED',checked.state,checked)

    def apply(self,value):
        try:
            value=contract.Envelope.model_validate(value)
            with self.journal.locked() as db:
                record=self.journal.get(db,contract.key_for(value))
                if record:
                    if record['envelope']!=value.model_dump(mode='json'):
                        return self.refusal(value,'REFUSED','conflicting single-use input')
                    # Redelivery is read-only; uncertain records require explicit reconcile.
                    return self.journal.result(db,record)
                if any(r['envelope']['request']['request_id']==value.request.request_id for r in self.journal.operations(db)):
                    return self.refusal(value,'REFUSED','request episode already consumed; fresh request required')
                if db.execute('SELECT disabled FROM metadata').fetchone()[0]:return self.refusal(value,'REFUSED','EMERGENCY_DISABLED')
                if any(r['state'] not in TERMINAL for r in self.journal.operations(db)):
                    return self.refusal(value,'REFUSED','CONFLICT: active/reserved/unknown target operation')
                if (len(self.journal.operations(db))>=1024
                        or db.execute('SELECT count(*) FROM receipts').fetchone()[0]>8189):
                    return self.refusal(value,'UNKNOWN','journal budget exhausted')
                config=self.config();start=self.now();mono=self.clock.monotonic()
                if not math.isfinite(mono):return self.refusal(value,'REFUSED','invalid monotonic clock')
                checked=contract.verify(value,config,self.store,start)
                if checked.state!='AUTHORIZED':return self.refusal(value,'REFUSED',checked.state,checked)
                if start>value.request.latest_start_at or start+contract.timedelta(seconds=15)>=value.signed.expires_at:
                    return self.refusal(value,'REFUSED','insufficient remaining start/cleanup budget',checked)
                with self.backend.pinned_session(config.enrollment) as session:
                    contract.validate_session(session,config.enrollment)
                    snapshot=contract.validate_snapshot(session.inspect(),config.enrollment,applying=True)
                    if snapshot.element_owner is not None:return self.refusal(value,'REFUSED','CONFLICT: owned set not empty',checked)
                    record=dict(envelope=value.model_dump(mode='json'),state='RESERVED',receipt_id=None,sequence=0,
                                start_lower_bound=start.isoformat(),monotonic_lower_bound=mono,
                                cleanup_deadline=(start+contract.timedelta(seconds=15)).isoformat(),
                                insertion_deadline=min(value.request.latest_start_at,value.signed.expires_at-contract.timedelta(seconds=15)).isoformat(),
                                enrollment=config.enrollment.model_dump(mode='json'),configuration_snapshot=config.model_dump(mode='json'))
                    reserved=self.make_receipt(value,'RESERVED','durable INTENT; application outcome unknown until readback',start,
                                     verification=checked,details=dict(original_deadlines=record['cleanup_deadline'],native_timeout_seconds=10))
                    self.checkpoint('before_reservation_persistence')
                    self.journal.save(db,record,reserved)
                    record=self.journal.get(db,contract.key_for(value))
                    self.checkpoint('after_reservation')
                    # Protected policy and signature + pinned namespace state revalidated.
                    current=self.config();now=self.now();current_mono=self.clock.monotonic()
                    checked=contract.verify(value,current,self.store,now)
                    delta=(now-start).total_seconds();elapsed=current_mono-mono
                    if checked.state!='AUTHORIZED' or now>value.request.latest_start_at or now+contract.timedelta(seconds=15)>=value.signed.expires_at:
                        return self.advance(db,record,'REFUSED',checked.state if checked.state!='AUTHORIZED' else 'late start',checked)
                    if not math.isfinite(elapsed) or elapsed<0 or delta<0 or abs(delta-elapsed)>1:
                        return self.advance(db,record,'REFUSED','clock discontinuity',checked)
                    if current!=config:return self.advance(db,record,'REFUSED','protected configuration changed',checked)
                    contract.validate_session(session,current.enrollment)
                    snapshot=contract.validate_snapshot(session.inspect(),current.enrollment,applying=True)
                    if snapshot.element_owner is not None:return self.advance(db,record,'UNKNOWN_CONFLICT','set changed after reservation',checked)
                    # Final check directly before one insertion; no retry on any uncertainty.
                    record=dict(record,start_lower_bound=now.isoformat(),monotonic_lower_bound=current_mono,
                                cleanup_deadline=(now+contract.timedelta(seconds=15)).isoformat())
                    # Persist final bounds BEFORE potential mutation, as a separate immutable transition.
                    self.advance(db,record,'RESERVED','final preflight and original commit/cleanup bounds',checked,
                                 details={'insert_request':contract.request_for(value,current.enrollment,'INSERT_ONCE').model_dump(mode='json')})
                    record=self.journal.get(db,contract.key_for(value))
                    self.checkpoint('before_application')
                    # Persistence/checkpoint may consume time; fail instead of using stale permission.
                    at=self.now();at_mono=self.clock.monotonic()
                    checked=contract.verify(value,self.config(),self.store,at)
                    if checked.state!='AUTHORIZED' or at>value.request.latest_start_at or at+contract.timedelta(seconds=15)>=value.signed.expires_at:
                        return self.advance(db,record,'REFUSED','final permission/budget expired',checked)
                    if not math.isfinite(at_mono) or at<now or at_mono<current_mono or abs((at-now).total_seconds()-(at_mono-current_mono))>1:
                        return self.advance(db,record,'REFUSED','final clock discontinuity',checked)
                    contract.validate_session(session,current.enrollment)
                    final_snapshot=contract.validate_snapshot(session.inspect(),current.enrollment,applying=True)
                    if final_snapshot.element_owner is not None:
                        return self.advance(db,record,'UNKNOWN_CONFLICT','owned set changed at final check',checked)
                    insertion_returned = False
                    try:
                        session.insert(contract.request_for(value,current.enrollment,'INSERT_ONCE'))
                        insertion_returned = True
                        self.checkpoint('after_application')
                        after=self.now();after_mono=self.clock.monotonic()
                        observed=contract.validate_snapshot(session.inspect(),current.enrollment,applying=False)
                        late=(after>value.request.latest_start_at or after+contract.timedelta(seconds=15)>value.signed.expires_at
                              or not math.isfinite(after_mono) or after<at or after_mono<at_mono
                              or abs((after-at).total_seconds()-(after_mono-at_mono))>1)
                        details=dict(ack_at=after.isoformat(),commit_lower_bound=at.isoformat(),commit_upper_bound=after.isoformat(),
                                     original_cleanup_deadline=record['cleanup_deadline'],observed=observed.model_dump(mode='json'))
                        if late or observed.element_owner!=contract.key_for(value):
                            return self.advance(db,record,'UNKNOWN','late/uncertain commit or readback; never reinsert',checked,details)
                        return self.advance(db,record,'APPLIED','test-double application read back; actual kernel/effect unverified',checked,details)
                    except Exception as error:
                        return self.advance(db,record,self.application_failure_state(error, insertion_returned),
                                            'insertion outcome: '+str(error),checked)
        except Exception as error:
            return self.refusal(value if isinstance(value,contract.Envelope) else None,'UNKNOWN',str(error))

    def _recover(self,db,record,remove):
        value=contract.Envelope.model_validate(record['envelope'])
        previous=contract.Enrollment.model_validate(record['enrollment'])
        current=self.config().enrollment
        if previous.namespace.boot!=current.namespace.boot:
            return self.advance(db,record,'BOOT_CHANGED','old enrollment invalid; no new namespace operation')
        if current!=previous:return self.advance(db,record,'UNKNOWN','namespace/enrollment replaced; no removal')
        try:
            with self.backend.pinned_session(current) as session:
                contract.validate_session(session,current)
                snapshot=contract.validate_snapshot(session.inspect(),current,applying=False)
                if snapshot.element_owner is None:
                    return self.advance(db,record,'NO_ACTIVE_BLOCK','element absent; past application/effect not inferred',
                        details=dict(previous_application_state=record['state'],original_cleanup_deadline=record['cleanup_deadline']))
                if snapshot.element_owner!=contract.key_for(value):
                    return self.advance(db,record,'UNKNOWN_CONFLICT','element ownership mismatch; removal prohibited')
                if remove:
                    session.remove(contract.request_for(value,current,'REMOVE_ONLY'))
                    observed=contract.validate_snapshot(session.inspect(),current,applying=False)
                    return self.advance(db,record,'RESTORED' if observed.element_owner is None else 'RESTORATION_UNCONFIRMED',
                                        'owned effect removal readback; connections NOT_TESTED',
                                        details=dict(observed=observed.model_dump(mode='json'),removal_attempted=True))
                # UTC and monotonic bounds retained in the record; no fresh duration origin.
                from datetime import datetime
                cleanup=datetime.fromisoformat(record['cleanup_deadline'])
                elapsed=self.clock.monotonic()-record['monotonic_lower_bound']
                elapsed_utc=(self.now()-datetime.fromisoformat(record['start_lower_bound'])).total_seconds()
                if (self.now()>=cleanup or not math.isfinite(elapsed) or elapsed<0 or elapsed_utc<0
                        or abs(elapsed-elapsed_utc)>1):
                    return self.advance(db,record,'UNKNOWN','effect persists past cleanup/clock bound; remove-only recovery needed')
                return self.advance(db,record,'RECOVERED_ACTIVE','matching owned effect; deadline unchanged',
                    details=dict(original_cleanup_deadline=record['cleanup_deadline'],observed_remaining_seconds=snapshot.remaining_seconds))
        except Exception as error:
            return self.advance(db,record,'UNKNOWN','target/removal unavailable: '+str(error))

    def recover(self,use_key,*,remove=False):
        # This is a host-admin API; there is no request-selected remove authorization.
        try:
            with self.journal.locked() as db:
                record=self.journal.get(db,use_key)
                if record is None:return self.refusal(None,'UNKNOWN','missing reservation; no target operation')
                return self._recover(db,record,remove)
        except Exception as error:return self.refusal(None,'UNKNOWN','reservation state unavailable: '+str(error))

    def emergency_disable(self):
        try:
            with self.journal.locked() as db:
                self.journal.disable(db)  # durable latch before any recovery, never auto-reenabled
                return [self._recover(db,r,True) for r in self.journal.operations(db) if r['state'] not in TERMINAL]
        except Exception as error:return [self.refusal(None,'UNKNOWN','disable/recovery state unavailable: '+str(error))]

    def explain(self,result):
        result=decode_receipt(result.model_dump(mode='json') if hasattr(result,'model_dump') else result)
        return dict(receipt=result.model_dump(mode='json'),application=result.state,
                    kernel_application='UNVERIFIED',denial='NOT_TESTED',restoration='NOT_TESTED',
                    limitations=['TEST_DOUBLE only; not a human approval or a guest isolation test.',
                                 'No universal exactly-once guarantee; uncertain reservations are consumed.'])

    def replay_receipt(self,result,value,config,historical_at):
        result=decode_receipt(result.model_dump(mode='json') if hasattr(result,'model_dump') else result)
        expected=identity(receipt_domain(result),result.model_dump(mode='json',exclude={'receipt_id'}))
        if result.receipt_id!=expected or result.input_sha256!=auth.sha(auth.encoded(value)):
            raise ValueError('receipt/input tamper')
        # Read-only integrity checking; cannot invoke backend or reset single-use state.
        with self.journal.locked() as db:
            row=db.execute('SELECT body FROM receipts WHERE id=?',(result.receipt_id,)).fetchone()
            if row is None or row[0]!=auth.encoded(result):raise ValueError('receipt not in immutable journal history')
        return dict(artifact=contract.replay(value,config,self.store,historical_at),receipt=self.explain(result),
                    currently_executable=False,backend_invoked=False)
