# V003: F02-R1 cleanup-entry correction

## Basis
The supplied correction review accepted F01/F03, but observed second SIGTERM and
SIGHUP before the cleanup mask skipping terminal/fd/handler restoration. It was
not a demonstrated credential disclosure, grant reset or live spending bypass.
The exact review ZIP and prior full candidate remain under preserved/ unchanged.

## Narrow change
Only launcher/credentials.py changes production prompt behavior. protect_process
is unchanged. Temporary handlers now only record the delivered signal, with no
exception; they remain installed through setup, read and cleanup entry. Exceptions
representing cancellation arise from explicit control flow. Read readiness is
polled in <=50 ms slices; the original absolute deadline still controls admission.
A cancellation coinciding with read is checked immediately afterward. The terminal
fd is opened O_NONBLOCK: if a terminal flush makes readiness stale, EAGAIN returns
to the prompt loop and rechecks cancellation/deadline, not an unbounded read. This
is not a retry of any provider request. Nonblocking write failure stops safely. No method
can hard-preempt every native syscall; the slice is not a real-time guarantee.

Cleanup blocks cancellation signals and uses nested finally scopes so a mask or
terminal-operation error still attempts fd and signal-state restoration. Pending
signals originally unblocked are noted before ownership is returned. They are not
consumed: restored original handlers receive pending signals after echo restoration
and fd closure. Caller-preblocked signals stay pending/blocked. A default original
TERM/HUP disposition may terminate the process at final unmask, after terminal
cleanup; this is expected, not a reset or relaunch. An already recorded cancellation
prevents successful return. A new signal after ownership handoff belongs to the
caller; prior handler behavior is not suppressed. No ordering promise is made for
racing signals. Actual terminal restore I/O failure retains echo failure explicitly.

## Regressions and probe adaptations
repair_tools/reviewer_pty_boundary_v002.py is a byte-identical copy of the separate
reviewer's helper. It dynamically locates cleanup mask and post-mask source lines;
its two before-mask failures and two post-mask controls are executed with only the
candidate path changed. The before-mask injection stays before the actual mask.
repair_tools/pty_cleanup_boundary.py is a disclosed derivative adding handler-entry,
timeout/error/normal-return cleanup, post-read cancellation, mask failure, original
blocked signals, stale-readiness flush and default-handler handoff. It uses real os.kill, deterministic
trace scheduling, new PTYs and synthetic consumed markers; no real secret is read.
This is not a measurement of natural failure probability or all schedules.

Three old unit-method fixtures with fake fd 55 now also supply select readiness.
One source-preservation test is renamed and checks that single permitted fixture
addition against archived V001. No original assertions are removed. The early
signal PTY helper no longer attempts a nonexistent EARLY_SIGTERM lookup if a
prompt becomes visible before cooperative cancellation. Full original sources,
original failed evidence and prior probe versions are retained in archived inputs.

## Preservation and scope
The entire 204-file active vendor matches launcher V002; all 169 baseline files
and 144 bridge test methods are unchanged. Worker, observations, parent process
protection, authority, state, wire, accounting, engine, supervisor, evaluator and
experiment limits are unchanged. Only prompt behavior, tests/helpers, package
version/labels, verification metadata, test plan/source lock and new docs differ.
The source-only stager uses a V003 package/branch label but performs no Git action.
No production grant/state operation is run by this development task.

## Outside this claim
SIGKILL/host loss, terminal I/O failure, arbitrary native stalls, extreme signal
floods, hostile same-user code and inherited handler bugs are not fully solved.
No core-dump/credential attack, live provider call, account audit or independent
review is implied. The new code needs owner verification and source-bound review.

## External implementation cross-check (not prior-review evidence)
Python signal documentation warns that asynchronous exceptions can interrupt any
bytecode, including cleanup; https://docs.python.org/3/library/signal.html .
Python select documentation says interrupted waits are retried when handlers do
not raise; https://docs.python.org/3/library/select.html . Bounded polling is used
rather than assuming a non-raising handler immediately unwinds select/read.
