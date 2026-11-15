"""Finite hash chain. A failed writer is permanently poisoned."""
import os
from .integrity import checked, sync_directory, read_file
from efs_integration.common import require, digest, json_bytes, load_json
MAX_EVENT = 2 * 1024 * 1024
MAX_EVENTS = 128
MAX_JOURNAL = 16 * 1024 * 1024
KINDS = {'START', 'INTENT', 'RESPONSE', 'RECEIPT', 'PROCESSED', 'FINAL', 'STOP', 'END'}

class Journal:
    def __init__(self, path, run_id, *, write=os.write, fsync=os.fsync):
        self.path = checked(path)
        self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        self.run_id = run_id
        self.sequence = 0
        self.previous = '0' * 64
        self.size = 0
        self.failed = False
        self.write, self.fsync = write, fsync
        try:
            fsync(self.fd)
            sync_directory(self.path.parent)
        except BaseException:
            self.close()
            raise

    def append(self, kind, data):
        require(not self.failed and self.fd is not None, 'JOURNAL_POISONED')
        require(kind in KINDS and self.sequence < MAX_EVENTS, 'JOURNAL_BOUND')
        body = {'schema': 'efs-runner-event/1', 'run_id': self.run_id,
                'trajectory_id': self.run_id + ':trajectory:0',
                'event_id': self.run_id + ':event:' + str(self.sequence),
                'sequence': self.sequence, 'previous_sha256': self.previous, 'kind': kind, 'data': data}
        event = {**body, 'sha256': digest(body)}
        raw = json_bytes(event, MAX_EVENT) + b'\n'
        require(self.size + len(raw) <= MAX_JOURNAL, 'JOURNAL_SIZE')
        try:
            remaining = memoryview(raw)
            while remaining:
                count = self.write(self.fd, remaining)
                require(type(count) is int and 0 < count <= len(remaining), 'JOURNAL_SHORT_WRITE')
                remaining = remaining[count:]
            self.fsync(self.fd)
        except BaseException:
            self.failed = True
            raise
        self.previous = event['sha256']
        self.sequence += 1
        self.size += len(raw)
        return event

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

def read_journal(path, run_id):
    raw = read_file(path, MAX_JOURNAL)
    partial = bool(raw and not raw.endswith(b'\n'))
    # Only LF commits a record. splitlines() also splits on bare CR, which
    # could hide a corrupt complete record and every committed record after it.
    lines = raw.split(b'\n')
    events = []
    previous = '0' * 64
    # The last segment is either empty or an uncommitted partial tail.
    for index, line in enumerate(lines[:-1]):
        require(index < MAX_EVENTS and len(line) <= MAX_EVENT, 'JOURNAL_BOUND')
        e = load_json(line, MAX_EVENT)
        require(type(e) is dict and set(e) == {'schema','run_id','trajectory_id','event_id','sequence','previous_sha256','kind','data','sha256'}, 'EVENT_KEYS')
        body = {k: v for k, v in e.items() if k != 'sha256'}
        require(e['schema'] == 'efs-runner-event/1' and e['run_id'] == run_id and
                e['trajectory_id'] == run_id + ':trajectory:0' and
                e['event_id'] == run_id + ':event:' + str(index) and
                type(e['sequence']) is int and e['sequence'] == index and
                e['previous_sha256'] == previous and e['sha256'] == digest(body) and
                type(e['kind']) is str and e['kind'] in KINDS and type(e['data']) is dict, 'EVENT_INTEGRITY')
        events.append(e)
        previous = e['sha256']
    return events, partial, digest({'journal_sha256': __import__('hashlib').sha256(raw).hexdigest(), 'bytes': len(raw)})
