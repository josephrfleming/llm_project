"""Fixed synthetic process-exit probes; no engine, authority or transport calls.

The parent supplies a new disposable directory under the selected storage's
scratch root. Exit 73 deliberately bypasses Journal.close and Python cleanup.
This observes process interruption on the current filesystem, NOT power loss.
"""
import argparse
import importlib
import json
import os
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
import launcher  # Registers the recovered bridge namespace, without transitions.

TARGETS = ('launcher.storage', 'efs_bridge.storage')
CREATE_BOUNDARIES = ('create_before_open', 'create_before_file_sync',
                     'create_after_file_sync', 'create_before_parent_sync',
                     'create_after_parent_sync')
APPEND_BOUNDARIES = ('append_before_write', 'append_partial_body',
                     'append_before_lf', 'append_after_write',
                     'append_before_sync', 'append_after_sync', 'append_after_return')
BOUNDARIES = CREATE_BOUNDARIES + APPEND_BOUNDARIES
RUN_ID = 'D01-SYNTHETIC'


def probe(target, boundary, output):
    if target not in TARGETS or boundary not in BOUNDARIES:
        raise ValueError('FIXED_D01_PROBE_REQUIRED')
    s = importlib.import_module(target)
    out = Path(output)
    s.new_run_directory(out)  # Real path restrictions remain active.
    path = out / 'JOURNAL.jsonl'
    journal = s.Journal.__new__(s.Journal)
    real_open, real_write, real_sync = os.open, os.write, os.fsync
    trace = []

    def stop():
        row = {'target': target, 'boundary': boundary, 'trace': trace,
               'writer_sequence': getattr(journal, 'sequence', None),
               'writer_previous': getattr(journal, 'previous', None),
               'writer_fd_open': getattr(journal, 'fd', None) is not None}
        raw = (json.dumps(row, sort_keys=True) + '\n').encode()
        while raw:
            raw = raw[real_write(1, raw):]
        os._exit(73)

    def opened(name, flags, *args, **kwargs):
        if name == path.name and flags & os.O_CREAT:
            trace.append('create_open_entered')
            if boundary == 'create_before_open':
                stop()
        return real_open(name, flags, *args, **kwargs)

    def synced(fd):
        phase = 'file' if fd == journal.fd else 'parent'
        trace.append(phase + '_sync_entered')
        if boundary == 'create_before_' + phase + '_sync':
            stop()
        real_sync(fd)
        trace.append(phase + '_sync_returned')
        if boundary == 'create_after_' + phase + '_sync':
            stop()

    with patch.object(s.os, 'open', side_effect=opened), \
            patch.object(s.os, 'fsync', side_effect=synced):
        s.Journal.__init__(journal, path, RUN_ID)
    if boundary in CREATE_BOUNDARIES:
        raise AssertionError('CREATE_BOUNDARY_NOT_REACHED')
    journal.append('PREFIX', {'synthetic': True, 'ordinal': 0})
    trace = ['prefix_append_returned']

    def written(fd, raw):
        trace.append('append_write_entered')
        if boundary == 'append_before_write':
            stop()
        if boundary in ('append_partial_body', 'append_before_lf'):
            cut = 19 if boundary == 'append_partial_body' else len(raw) - 1
            # Complete exactly the selected prefix even on real short writes.
            pending = raw[:cut]
            while pending:
                pending = pending[real_write(fd, pending):]
            trace.append('partial_write_returned')
            stop()
        count = real_write(fd, raw)
        trace.append('append_write_returned')
        if boundary == 'append_after_write':
            stop()
        return count

    def append_synced(fd):
        trace.append('append_sync_entered')
        if boundary == 'append_before_sync':
            stop()
        real_sync(fd)
        trace.append('append_sync_returned')
        if boundary == 'append_after_sync':
            stop()

    with patch.object(s.os, 'write', side_effect=written), \
            patch.object(s.os, 'fsync', side_effect=append_synced):
        journal.append('ATTEMPT', {'synthetic': True, 'ordinal': 1, 'text': 'é'})
    trace.append('append_returned')
    if boundary == 'append_after_return':
        stop()
    raise AssertionError('APPEND_BOUNDARY_NOT_REACHED')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', choices=TARGETS)
    parser.add_argument('boundary', choices=BOUNDARIES)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    probe(args.target, args.boundary, args.output)
