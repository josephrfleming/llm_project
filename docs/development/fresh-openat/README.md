# Prepared fresh-event integration — NOT EXECUTED

Only local implementation and synthetic tests are authorized now. No guest facts were
queried. No applicable AGENTS.md was found in workspace/ancestor inspection. The saved
`build/dev-guest-endpoint-resumed-ezev2kx2/summary.json` was read, not reproduced.
Existing uncommitted implementation and all historical evidence are preserved.

Reused: endpoint handoff ApprovedSource/Segment models, strict JSON, SHA-256, atomic
file publisher; existing accept, Scope, ProcessIndex, numeric openat adapter, policy,
claims, native raw replay, Candidate indexes and acceptance/routing replay. Existing
SSH/SCP transport is used unchanged. `local_pilot/transport.py` is a model API transport
and is unrelated. Historical controllers combine reference/calibration collection with
capture and are unsuitable for this task; none will be invoked. The new producer only
supervises one finite command and publishes the existing completed segment format.

## Future preparation: ARCH HOST

Commands below are a future authorized sequence, not commands run during preparation.
Use this exact new area once; if it exists, stop rather than reuse it.

```bash
cd /home/whitehat/Desktop/evidence-first-soc
umask 077
mkdir build/dev-fresh-openat-001
A="$PWD/build/dev-fresh-openat-001"
mkdir "$A/inbox" "$A/store"
cp docs/development/fresh-openat/watchlist.json "$A/watchlist.json"
ssh -S /home/whitehat/.ssh/efs-codex/lab.sock -O check whitehat@192.168.122.250
```

The socket may have expired. If the check fails, stop and let the operator establish
an authorized shared session through their terminal. Never ask for a password in chat,
change credentials, or silently fall back to another authentication method. All future
SSH/SCP commands use BatchMode=yes and ConnectTimeout=10; wrap transfers with
`timeout 30s`. Transport is administrative delivery, not part of the guest workload.

The guest needs an already provisioned Python environment capable of importing this
repository (including its existing dependencies). Verify it during authorized setup;
if unavailable, stop and report that prerequisite, without installing packages. Stage
this prepared source under `/home/whitehat/efs-fresh-openat-dev-001/app/src` via existing
SCP, after the guest directory creation below:

```bash
timeout 30s scp -r -o BatchMode=yes -o ConnectTimeout=10 \
  -o ControlPath=/home/whitehat/.ssh/efs-codex/lab.sock \
  src whitehat@192.168.122.250:/home/whitehat/efs-fresh-openat-dev-001/app/
timeout 30s scp -o BatchMode=yes -o ConnectTimeout=10 \
  -o ControlPath=/home/whitehat/.ssh/efs-codex/lab.sock \
  docs/development/fresh-openat/{workload.py,watchlist.json} \
  whitehat@192.168.122.250:/home/whitehat/efs-fresh-openat-dev-001/
```

## Future preparation: UBUNTU GUEST, operator terminal

Keep this terminal session for sudo and capture. All preparation below is unprivileged,
except the explicit terminal sudo authentication step. Do not reuse the directory.

```bash
umask 077
G=/home/whitehat/efs-fresh-openat-dev-001
mkdir "$G"
mkdir "$G/private" "$G/app" "$G/segments" "$G/empty-signatures"
printf 'harmless development demonstration\n' > "$G/private/harmless.txt"
chmod 600 "$G/private/harmless.txt"
```

After staging from Arch, choose the existing guest Python executable, for example
`PY=/usr/bin/python3` only if the following succeeds. Do not presume Arch's venv exists
on the guest. Pin verification is unprivileged and occurs before capture:

```bash
PY=/usr/bin/python3
export PYTHONPATH="$G/app/src"
"$PY" -c 'from evidence_first_soc.endpoint_v1.producer import capture'
TRACEE=/home/whitehat/tracee-v0.24.1-stage/extracted/dist/tracee
printf '%s  %s\n' \
  23d14028d6112c303e42695da5ab9f2fec45745f691e68e9f08d915bb2b19475 \
  "$TRACEE" | sha256sum -c -
"$TRACEE" version
"$TRACEE" --help > "$G/tracee-help.txt"
/usr/bin/timeout --help > "$G/timeout-help.txt"
```

Require version v0.24.1 and supported `--events`, `--scope tree=`, JSON output,
`--log debug`, empty signatures directory and numeric argument output. The recorded
installed invocation used precisely these options without argument parsing output.
Check current help/config before launch; if pin/options disagree, stop. No symbolic
argument parsing or broader fallback capture is permitted. A filter startup error is
failure, never a reason to remove a filter.

Record actual fresh guest hostname, boot and identities, without using live-004 facts:

```bash
"$PY" - <<'PY'
import json, socket, uuid
from pathlib import Path
root=Path('/home/whitehat/efs-fresh-openat-dev-001')
source=dict(source_id='dev-fresh-openat-001', source='tracee',
 source_profile='tracee-v0.24.1-openat-numeric', host=socket.gethostname(),
 boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
 collector_session='dev-fresh-'+str(uuid.uuid4()), sensor='tracee-v0.24.1')
(root/'source.json').write_text(json.dumps(source)+'\n')
PY
```

On ARCH HOST, copy source.json over the same bounded SCP connection:

```bash
timeout 30s scp -o BatchMode=yes -o ConnectTimeout=10 \
  -o ControlPath=/home/whitehat/.ssh/efs-codex/lab.sock \
  whitehat@192.168.122.250:/home/whitehat/efs-fresh-openat-dev-001/source.json "$A/"
```

Compare guest
hostname to the intended machine `evidence-soc-tracee-lab`. The operator explicitly
reviews and approves the *actual* tuple. On Arch, only after that review:

```bash
.venv/bin/python - <<'PY'
import json
from pathlib import Path
from evidence_first_soc.endpoint_v1.handoff import ApprovedSource, Configuration, encoded
root=Path('build/dev-fresh-openat-001')
source=ApprovedSource.model_validate_json((root/'source.json').read_bytes())
config=Configuration(schema_version='endpoint-inbox-config/1.0.0', sources=[source])
with (root/'operator-config.json').open('xb') as f: f.write(encoded(config.model_dump(mode='json')))
PY
```

This allowlist is an operator trust decision backed by the authorized SSH session and
review; internally consistent manifests and digests do not authenticate producer
identity. Clock error is left unknown, not copied from historical calibration. Boot
must be unchanged at capture end; otherwise stop and retain the partial attempt.

## Future operation and capture: UBUNTU GUEST

First start the unprivileged waiting workload; it records its actual PID before capture,
opens nothing on the watchlist until readiness, has no children and expires after 55s.
Run capture promptly in the same terminal after sudo authentication; the 55s waiting
bound may expire during setup, in which case stop and do not start another operation.

```bash
sudo -v
"$PY" "$G/workload.py" > "$G/workload.stdout" 2> "$G/workload.stderr" &
WORKLOAD_JOB=$!
while test ! -f "$G/workload-pid.json"; do
  kill -0 "$WORKLOAD_JOB" || exit 1
  sleep .02
done
WORKLOAD_PID=$("$PY" -c 'import json; print(json.load(open("/home/whitehat/efs-fresh-openat-dev-001/workload-pid.json"))["pid"])')
"$PY" -m evidence_first_soc.endpoint_v1.producer \
  --parent "$G/segments" --source "$G/source.json" --segment-id fresh-001 -- \
  sudo -n /usr/bin/timeout --preserve-status --signal=INT --kill-after=5s 35s \
  "$TRACEE" \
  --events openat.data.pathname=/home/whitehat/efs-fresh-openat-dev-001/private/harmless.txt \
  --events openat.data.mode=0 --scope "tree=$WORKLOAD_PID" \
  --signatures-dir "$G/empty-signatures" --output json --log debug
PRODUCER_STATUS=$?
wait "$WORKLOAD_JOB"
WORKLOAD_STATUS=$?
```

After capture on UBUNTU GUEST, verify the boot has not changed:

```bash
"$PY" - <<'PY'
import json
from pathlib import Path
root=Path('/home/whitehat/efs-fresh-openat-dev-001')
assert json.loads((root/'source.json').read_bytes())['boot'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
assert not (root/'segments/fresh-001.control/failed.json').exists()
assert (root/'segments/fresh-001.control/completed.json').exists()
PY
```

Require both statuses zero, a workload-completed.json, fresh readiness, clean collector
exit, completed.json and stable actual boot. Capture scope is the approved guest boot
and session, openat only, exact absolute pathname, mode zero, and the already running
workload PID tree (no children). Flags are retained numerically and validated by the
adapter rather than prescribed; libc may add O_CLOEXEC. The sole operation is
`os.open(PATH, os.O_RDONLY, 0)` (explicit Python mode argument zero) then `os.close(fd)`; no read or content transfer occurs.
The policy is the separate development watchlist shipped here, exactly that one path.
A MATCH produces INVESTIGATE regardless of syscall outcome; the captured return value
separately determines SUPPORTED/REFUTED/INSUFFICIENT for OPEN_RETURNED_FD.

Readiness is the inspected pinned collector's `Tracee is ready callback` stderr marker,
while its process is alive, followed by a freshly published ready gate. It is a collector
assertion, not independent proof of completeness. The gate carries the original monotonic readiness and operation deadlines. The
waiting workload checks the minimum of those deadlines and its own independent wait
deadline immediately before the sole open. An expired or delayed gate does not release
it, including when gate publication itself overruns. The workload's bounded sleeps
consume its original 55-second wait allowance. The producer does not generate preparation events.
Publication requires zero exit, readiness, nonempty strict JSON objects, final newline,
and no collector ERROR/FATAL/PANIC or clock-support warning. Missing/ambiguous records,
PID disagreement or timestamps outside the workload bracket fail attribution rather
than manufacture success. These same-guest timestamps are a consistency check, not a
new calibrated independent reference pair.

The producer has one original monotonic start `t0`. Direct calls start at entry to
`capture()`, before source/identity validation and directory/metadata creation. CLI
invocation starts at entry to `main()`, before argument parsing and source-file loading,
and passes that same origin into capture. Interpreter/module import and earlier guest
setup are outside this interval. The timed interval ends at the final successful clock
check after stream/selector closure, segment validation, manifest publication, ready
rename, parent-directory sync and completion-marker publication. Cleanup waits on
failure use the same origin; they never create another full timeout.

Default timing relationships (all deadlines are ceilings):

| Phase | Absolute deadline / allowance |
|---|---|
| Producer lifecycle | `D = t0 + 45s` |
| Active startup/readiness/output handling | `A = D - 5s = t0 + 40s` |
| Readiness and workload release | `R = min(t0 + 20s, A)` |
| Privileged Tracee timer at launch time `L` | `C = min(35s, A - L - 5s)`; must be positive |
| Privileged shutdown escalation | Existing `--kill-after=5s`; planned `L + C + 5s <= A` |
| Producer TERM wait | At most `min(2.5s, t0 + 42.5s - now)` |
| Producer KILL wait | At most `min(2.5s, D - now)` |
| Validation, all success publication and finalization | Remaining time before `D` |

The producer shortens only the exact prepared sudo/timeout wrapper's `35s` duration,
records the actual argv, and leaves scope/output/filter arguments unchanged. For
example, startup consuming 3 seconds leaves at most 32 seconds before Tracee's INT,
then at most 5 seconds for its privileged escalation, all within `t0 + 40s`.
Readiness at 19 seconds consumes those original 19 seconds; it never starts a new
35-second capture. Readiness is also limited by startup costs and active-phase time.
A nonpositive remaining collection allowance prevents launch. Collector creation
retains `process_group=0` and the caller's terminal session; no new session is detached
from the sudo authentication context.

The five-second producer reserve is **shared** across TERM/KILL stages. Fixed stage
cutoffs come from `t0`, and each wait is additionally capped to 2.5 seconds and its
remaining cutoff. If handling returns at 44.5 seconds, TERM has no wait allowance and
KILL can wait at most 0.5 seconds. At/after 45 seconds, neither stage begins a positive
wait. Signals may still be requested for the owned group, without a wait. `poll()`
observations and permission failures do not establish termination. Success requires
observed zero command exit and disappearance of its original owned process group.
The privileged wrapper's normal successful exit relies on sudo/timeout waiting for
its collector; it does not independently enumerate arbitrary root descendants.

Selector waits are capped to the applicable remaining readiness/operation allowance
and 50ms. Pipes are nonblocking. Process waits are always explicit and capped; there
is no unbounded wait in finally, no fresh cleanup timeout, and no second collection.
Deadline checks surround potentially slow success operations and guard workload
release and publication. A ready directory alone is not an on-time completion receipt.

Record/byte bounds remain: 16 physical records, 8 KiB per record, 64 KiB telemetry and
64 KiB stderr. Partial prefixes are retained at limits. Only validated, complete exact
JSONL bytes from a confirmed terminated command can be published. Normal Tracee INT
at its finite timeout is allowed only if Tracee actually returns zero;
`--preserve-status` retains that result. Forced kill and unconfirmed termination fail.

`completed.json` records the measured elapsed checkpoint immediately before writing
that final marker, with an explicit checkpoint label, budget and observed termination.
The producer checks the clock again after writing it and immediately before success.
`failed.json` distinguishes FAILED from DEADLINE_EXCEEDED, records the failure phase,
deadline-exceeded phase, elapsed checkpoint before failure diagnostic publication,
requested signals and confirmed/unconfirmed termination, and whether ready rename
already completed. A deadline crossed during validation or publication is failure.
If rename or the completion marker already became visible, preserve it and record the
failure; do not delete/undo evidence. A failed marker forbids delivery even if ready or
completed artifacts exist. Failure diagnostic publication is best effort and may occur
outside the timed work interval; its labelled measurement is not a claim that later
reporting I/O finished at that instant.

This is deadline accounting, **not a hard real-time wall-clock guarantee**. OS process
creation/scheduling, poll/signalling calls, stream close, and filesystem write/fsync/
rename operations can block or return late. Clock checks cannot interrupt them. Such
an observed overrun cannot produce a successful return, and no additional positive
wait or new collection/release/publication starts after observed expiry. Best-effort
failure reporting can itself block or fail; absence of a failure marker does not override
an unsuccessful command status. These limits do not cover SSH/SCP transfer, Arch
acceptance/replay, CLI imports, the separately waiting workload, or operator setup.

The root timeout owns privileged shutdown, since the unprivileged producer may lack
permission to signal Tracee. On failure inspect failed.json and preserve the attempt.
Termination requested but unconfirmed requires operator review in the same authenticated
terminal, targeted only to this demonstration's processes; no cleanup success is implied.
Never terminate unrelated processes. No cleanup removes evidence, credentials or
directories. No root application, receiver, workload or Codex is proposed. The timer
repair and all associated regression work are offline preflight changes: zero live
collector launches and zero measured workload operations. Live execution remains stopped
and requires a fresh instruction; the earlier authorization is not automatically resumed.

## Future delivery, accept and replay: ARCH HOST

After confirmed completion, source/manifest/control evidence stays on guest. Only the
closed two-file segment is sent to the new inbox; retain source context and workload
receipts separately for verification. Use explicit filenames, not globbed sensor output.

```bash
mkdir "$A/inbox/fresh-001.partial"
for file in manifest.json tracee.jsonl; do
  timeout 30s scp -o BatchMode=yes -o ConnectTimeout=10 \
    -o ControlPath=/home/whitehat/.ssh/efs-codex/lab.sock \
    "whitehat@192.168.122.250:/home/whitehat/efs-fresh-openat-dev-001/segments/fresh-001.ready/$file" \
    "$A/inbox/fresh-001.partial/$file" || exit 1
done
timeout 30s scp -o BatchMode=yes -o ConnectTimeout=10 \
  -o ControlPath=/home/whitehat/.ssh/efs-codex/lab.sock \
  whitehat@192.168.122.250:/home/whitehat/efs-fresh-openat-dev-001/workload-completed.json "$A/"
.venv/bin/python - <<'PY'
from pathlib import Path
from evidence_first_soc.endpoint_v1.handoff import Segment, digest
root=Path('build/dev-fresh-openat-001/inbox/fresh-001.partial')
m=Segment.model_validate_json((root/'manifest.json').read_bytes())
b=(root/'tracee.jsonl').read_bytes()
assert 0 < len(b) <= 65536 and len(b)==m.byte_length and digest(b)==m.sha256
assert b.endswith(b'\n') and b.count(b'\n')==m.record_count <= 16
root.rename(root.with_name('fresh-001.ready'))
PY
.venv/bin/soc --data-dir "$A/store" endpoint-handoff accept "$A/inbox" \
  --config "$A/operator-config.json" --rules "$A/watchlist.json" \
  --max-inbox-entries 1 --max-segments 1 \
  --max-segment-bytes 65536 --max-segment-records 16 \
  --max-batch-bytes 65536 --max-batch-records 16 > "$A/accept.json"
.venv/bin/python docs/development/fresh-openat/verify.py "$A" > "$A/verification.json"
CID=$(.venv/bin/python -c 'import json;print(json.load(open("build/dev-fresh-openat-001/verification.json"))["candidate_id"])')
RECEIPT=$(.venv/bin/python -c 'import json;print(json.load(open("build/dev-fresh-openat-001/verification.json"))["acceptance"])')
ROUTE=$(.venv/bin/python -c 'import json;print(json.load(open("build/dev-fresh-openat-001/verification.json"))["routing_manifest"])')
.venv/bin/soc --data-dir "$A/store" candidate explain "$CID" > "$A/explanation.json"
.venv/bin/soc --data-dir "$A/store" endpoint-handoff replay "$RECEIPT" > "$A/acceptance-replay.json"
.venv/bin/soc --data-dir "$A/store" endpoint replay "$ROUTE" > "$A/routing-replay.json"
```

Execute each step only after the previous step succeeds. Inspect explanation and actual
outcome status; never prescribe PID, descriptor, return value, Candidate ID or record
position. `verify.py` uses replayed locators to recover all original JSONL bytes in byte
order and requires exactly one matching Candidate attributable to the actual workload.
An INSUFFICIENT verdict is reported as insufficient evidence, not full success.
Expected guest artifacts: fresh source context, workload PID/completion, exact command,
readiness and logs under fresh-001.control, and the closed manifest.json/tracee.jsonl in
fresh-001.ready. Expected Arch artifacts: dedicated inbox/store, approved operator
config, immutable acceptance/routing/policy/source bundles, explanations/replays and
recovered.jsonl equal to the complete source. No redelivery demonstration is needed.

Authentication/startup failure: no operation without readiness, no publication.
Publication failure: preserve partial/control artifacts; do not deliver. A failure after
rename can leave a ready directory; failed.json forbids delivery even then. Transport
failure: retain incomplete Arch partial, never accept it. Acceptance/routing failure:
retain inbox/store and report actual status; no candidate success claim or automatic
new capture. Retrying existing receiver persistence is available with identical inputs,
not an automatic campaign. A later retry must use a fresh approved run area/session if
it generates a new event. Preserve all prior synthetic conflicts and failed attempts.
