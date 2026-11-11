"""Future guest operation only. Preparation task must not run this file."""
import json
import os
from pathlib import Path
import time

ROOT = Path('/home/whitehat/efs-fresh-openat-dev-001')
CONTROL = ROOT / 'segments/fresh-001.control'
begin = time.monotonic()
# This process is started before capture, and has no children. Its PID is discovered,
# never prescribed. Initialization and polling do not open the watchlisted file.
(ROOT / 'workload-pid.json').write_text(json.dumps(dict(pid=os.getpid(), uid=os.getuid())))
deadline = begin + 55
while not (CONTROL / 'ready.json').exists():
    if (CONTROL / 'failed.json').exists() or time.monotonic() >= deadline:
        raise SystemExit('No fresh readiness: operation not performed')
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise SystemExit("Workload wait deadline expired")
    time.sleep(min(.02, remaining))
if (CONTROL / 'failed.json').exists() or (CONTROL / 'completed.json').exists():
    raise SystemExit('Collector already finished/failed')
# Reject a stale gate. This directory must be fresh and never reused.
if time.time() - (CONTROL / 'ready.json').stat().st_mtime > 1:
    raise SystemExit('Readiness gate stale')
gate = json.loads((CONTROL / 'ready.json').read_bytes())
release_deadline = min(deadline, gate['release_deadline_monotonic'], gate['operation_deadline_monotonic'])
if not gate['ready'] or time.monotonic() >= release_deadline:
    raise SystemExit('Producer release deadline expired: operation not performed')
started = time.time_ns()
# Same guest/boot monotonic domain. Check again immediately before the sole operation.
if time.monotonic() >= release_deadline:
    raise SystemExit('Producer release deadline expired: operation not performed')
fd = os.open('/home/whitehat/efs-fresh-openat-dev-001/private/harmless.txt', os.O_RDONLY, 0)
os.close(fd)
(ROOT / 'workload-completed.json').write_text(json.dumps(dict(pid=os.getpid(), uid=os.getuid(),
    started_ns=started, finished_ns=time.time_ns(), operation='one open and close; no read')))
