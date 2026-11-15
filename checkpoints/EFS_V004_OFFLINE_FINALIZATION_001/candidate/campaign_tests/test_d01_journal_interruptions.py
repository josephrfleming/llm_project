"""D01 independent journal characterization, distinct from frozen runtime tests."""
import errno
import hashlib
import importlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch
import uuid

from launcher import ROOT
from campaign_tests.d01_journal_probe import (
    TARGETS, CREATE_BOUNDARIES, APPEND_BOUNDARIES, RUN_ID)

OBSERVATIONS = []


class SyntheticInterruption(BaseException):
    """Tests BaseException cleanup independently of ordinary I/O errors."""


def expected_bytes(s):
    previous = s.ZERO_HASH
    records = []
    for sequence, (kind, data) in enumerate((
            ('PREFIX', {'synthetic': True, 'ordinal': 0}),
            ('ATTEMPT', {'synthetic': True, 'ordinal': 1, 'text': 'é'}))):
        body = {'schema': 'efs-bridge-event/1', 'run_id': RUN_ID,
                'sequence': sequence, 'kind': kind, 'data': data,
                'previous_sha256': previous}
        previous = hashlib.sha256(s.canonical(body)).hexdigest()
        records.append(s.canonical({**body, 'sha256': previous}) + b'\n')
    return records


class D01JournalInterruptionTests(unittest.TestCase):
    def setUp(self):
        self.created = []

    def tearDown(self):
        for path in self.created:
            if path.exists():
                shutil.rmtree(path)

    def output(self, s):
        path = s.SCRATCH / ('d01-synthetic-' + uuid.uuid4().hex)
        self.created.append(path)
        return path

    def child(self, s, boundary):
        out = self.output(s)
        proc = subprocess.run([sys.executable, '-I', '-B',
            str(ROOT / 'campaign_tests/d01_journal_probe.py'),
            s.__name__, boundary, str(out)], capture_output=True, timeout=15)
        # Retain a failed probe's process record before assertions.
        row = {'partition': 'actual_process_exit', 'target': s.__name__,
               'boundary': boundary, 'returncode': proc.returncode,
               'stderr': proc.stderr.decode('utf-8', errors='replace')}
        OBSERVATIONS.append(row)
        self.assertEqual(proc.returncode, 73, row)
        row.update(json.loads(proc.stdout))
        return out / 'JOURNAL.jsonl', row

    def replay(self, s, path, expected, count):
        before = path.read_bytes()
        self.assertEqual(before, expected)
        first = s.read_journal(path, RUN_ID)
        second = s.read_journal(path, RUN_ID)
        self.assertEqual(first, second)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(len(first['events']), count)
        self.assertEqual(first['byte_sha256'], hashlib.sha256(before).hexdigest())
        tail = before.rsplit(b'\n', 1)[-1]
        self.assertEqual(first['incomplete_tail'], bool(tail))
        self.assertEqual(first['tail_bytes'], len(tail))
        return {'visible_bytes': len(before), 'visible_events': count,
                'tail_bytes': len(tail), 'read_only_repeatable': True,
                'journal_sha256': first['byte_sha256']}

    def test_process_exit_at_creation_sync_boundaries(self):
        for target in TARGETS:
            s = importlib.import_module(target)
            for boundary in CREATE_BOUNDARIES:
                with self.subTest(target=target, boundary=boundary):
                    path, row = self.child(s, boundary)
                    expected_trace = {
                        'create_before_open': ['create_open_entered'],
                        'create_before_file_sync': ['create_open_entered', 'file_sync_entered'],
                        'create_after_file_sync': ['create_open_entered', 'file_sync_entered', 'file_sync_returned'],
                        'create_before_parent_sync': ['create_open_entered', 'file_sync_entered', 'file_sync_returned', 'parent_sync_entered'],
                        'create_after_parent_sync': ['create_open_entered', 'file_sync_entered', 'file_sync_returned', 'parent_sync_entered', 'parent_sync_returned'],
                    }[boundary]
                    self.assertEqual(row['trace'], expected_trace)
                    if boundary == 'create_before_open':
                        self.assertFalse(path.exists())
                        row.update(visible_bytes=0, visible_events=0, file_present=False)
                    else:
                        row.update(self.replay(s, path, b'', 0), file_present=True)
                        with self.assertRaises(FileExistsError):
                            s.Journal(path, RUN_ID)
                    row['loss_or_uncertainty'] = (
                        'No event attempted; pathname persistence unconfirmed until parent fsync returns. '
                        'Actual power-loss persistence untested.')

    def test_process_exit_at_append_write_sync_and_return_boundaries(self):
        for target in TARGETS:
            s = importlib.import_module(target)
            prefix, attempt = expected_bytes(s)
            for boundary in APPEND_BOUNDARIES:
                with self.subTest(target=target, boundary=boundary):
                    path, row = self.child(s, boundary)
                    suffix = (b'' if boundary == 'append_before_write' else
                              attempt[:19] if boundary == 'append_partial_body' else
                              attempt[:-1] if boundary == 'append_before_lf' else attempt)
                    count = 1 + int(suffix == attempt)
                    row.update(self.replay(s, path, prefix + suffix, count))
                    self.assertEqual(row['writer_sequence'],
                                     2 if boundary == 'append_after_return' else 1)
                    self.assertTrue(row['writer_fd_open'])
                    expected_trace = ['prefix_append_returned', 'append_write_entered']
                    if boundary in ('append_partial_body', 'append_before_lf'):
                        expected_trace.append('partial_write_returned')
                    elif boundary != 'append_before_write':
                        expected_trace.append('append_write_returned')
                        if boundary != 'append_after_write':
                            expected_trace.append('append_sync_entered')
                        if boundary in ('append_after_sync', 'append_after_return'):
                            expected_trace.append('append_sync_returned')
                        if boundary == 'append_after_return':
                            expected_trace.append('append_returned')
                    self.assertEqual(row['trace'], expected_trace)
                    row['attempt_bytes_absent'] = len(attempt) - len(suffix)
                    row['attempt_replayed'] = count == 2
                    row['append_acknowledged'] = boundary == 'append_after_return'
                    row['sync_return_observed'] = 'append_sync_returned' in row['trace']
                    row['loss_or_uncertainty'] = (
                        'Unframed attempted event omitted from replay; prefix preserved.' if count == 1 else
                        'Visible LF-framed event is replayed even without append acknowledgment; '
                        'visibility alone does not establish successful fsync.')
                    with self.assertRaises(FileExistsError):
                        s.Journal(path, RUN_ID)

    def test_io_errors_and_baseexceptions_poison_without_acknowledgment(self):
        for target in TARGETS:
            s = importlib.import_module(target)
            prefix, attempt = expected_bytes(s)
            for error_type in (OSError, SyntheticInterruption):
                for boundary in ('before_write', 'partial_write', 'before_sync', 'after_sync'):
                    with self.subTest(target=target, error=error_type.__name__, boundary=boundary):
                        out = s.new_run_directory(self.output(s))
                        path = out / 'JOURNAL.jsonl'
                        journal = s.Journal(path, RUN_ID)
                        journal.append('PREFIX', {'synthetic': True, 'ordinal': 0})
                        previous, fd = journal.previous, journal.fd
                        real_write, real_sync = os.write, os.fsync
                        error = (OSError(errno.EIO, 'D01_SYNTHETIC') if error_type is OSError
                                 else SyntheticInterruption('D01_SYNTHETIC'))
                        def written(actual_fd, raw):
                            if boundary == 'before_write':
                                raise error
                            if boundary == 'partial_write':
                                real_write(actual_fd, raw[:19])
                                raise error
                            return real_write(actual_fd, raw)
                        def synced(actual_fd):
                            if boundary == 'after_sync':
                                real_sync(actual_fd)
                            raise error
                        try:
                            with patch.object(s.os, 'write', side_effect=written), \
                                    patch.object(s.os, 'fsync', side_effect=synced):
                                with self.assertRaises(error_type):
                                    journal.append('ATTEMPT', {'synthetic': True, 'ordinal': 1, 'text': 'é'})
                            self.assertTrue(journal.failed)
                            self.assertIsNone(journal.fd)
                            with self.assertRaises(OSError) as closed:
                                os.fstat(fd)
                            self.assertEqual(closed.exception.errno, errno.EBADF)
                            self.assertEqual((journal.sequence, journal.previous, journal.size),
                                             (1, previous, len(prefix)))
                            with self.assertRaisesRegex(s.StorageError, '^JOURNAL_POISONED$'):
                                journal.append('RETRY', {})
                            suffix = b'' if boundary == 'before_write' else attempt[:19] if boundary == 'partial_write' else attempt
                            row = {'partition': 'exception_cleanup', 'target': target,
                                   'error': error_type.__name__, 'boundary': boundary,
                                   'writer_poisoned': True, 'descriptor_closed': True,
                                   'append_acknowledged': False,
                                   'loss_or_uncertainty': 'Visible complete bytes do not prove successful sync; partial bytes are not replayed.'}
                            row.update(self.replay(s, path, prefix + suffix,
                                                   1 + int(suffix == attempt)))
                            OBSERVATIONS.append(row)
                        finally:
                            journal.close()

    def test_creation_sync_failure_closes_and_preserves_exclusive_file(self):
        for target in TARGETS:
            s = importlib.import_module(target)
            for failed_sync in (1, 2):
                with self.subTest(target=target, sync=failed_sync):
                    out = s.new_run_directory(self.output(s))
                    path = out / 'JOURNAL.jsonl'
                    journal = s.Journal.__new__(s.Journal)
                    real_sync = os.fsync
                    calls, descriptor = [], []
                    def synced(fd):
                        calls.append(fd)
                        if len(calls) == failed_sync:
                            descriptor.append(journal.fd)
                            raise OSError(errno.EIO, 'D01_CREATE_SYNC')
                        real_sync(fd)
                    with patch.object(s.os, 'fsync', side_effect=synced):
                        with self.assertRaisesRegex(OSError, 'D01_CREATE_SYNC'):
                            s.Journal.__init__(journal, path, RUN_ID)
                    self.assertTrue(journal.failed)
                    self.assertIsNone(journal.fd)
                    with self.assertRaises(OSError) as closed:
                        os.fstat(descriptor[0])
                    self.assertEqual(closed.exception.errno, errno.EBADF)
                    with self.assertRaises(FileExistsError):
                        s.Journal(path, RUN_ID)
                    row = {'partition': 'creation_sync_error', 'target': target,
                           'failed_sync': failed_sync, 'writer_poisoned': True,
                           'descriptor_closed': True,
                           'loss_or_uncertainty': 'Empty file visible; creation durability unconfirmed after failed sync.'}
                    row.update(self.replay(s, path, b'', 0))
                    OBSERVATIONS.append(row)

    def test_short_write_control_syncs_only_after_complete_frame(self):
        for target in TARGETS:
            s = importlib.import_module(target)
            with self.subTest(target=target):
                out = s.new_run_directory(self.output(s))
                path = out / 'JOURNAL.jsonl'
                journal = s.Journal(path, RUN_ID)
                real_write, real_sync = os.write, os.fsync
                trace, written_bytes = [], bytearray()
                def written(fd, raw):
                    count = real_write(fd, raw[:3])
                    written_bytes.extend(raw[:count])
                    trace.append('write')
                    return count
                def synced(fd):
                    self.assertTrue(written_bytes.endswith(b'\n'))
                    trace.append('sync')
                    return real_sync(fd)
                try:
                    with patch.object(s.os, 'write', side_effect=written), \
                            patch.object(s.os, 'fsync', side_effect=synced):
                        journal.append('PREFIX', {'synthetic': True, 'ordinal': 0})
                    self.assertGreater(trace.count('write'), 1)
                    self.assertEqual(trace[-1], 'sync')
                    self.assertEqual(trace.count('sync'), 1)
                    self.assertEqual(journal.sequence, 1)
                finally:
                    journal.close()
                row = {'partition': 'short_write_control', 'target': target,
                       'write_calls': trace.count('write'), 'sync_calls': 1,
                       'loss_or_uncertainty': 'No loss observed; successful fsync is conditional on filesystem contract, not a power-loss test.'}
                row.update(self.replay(s, path, expected_bytes(s)[0], 1))
                OBSERVATIONS.append(row)


if __name__ == '__main__':
    unittest.main()
