# Human execution handoff

## Exact smoke command — run once in a real terminal

```sh
/usr/bin/bash /home/whitehat/Desktop/evidence-first-soc/experiments/phase12d_r2/source_visibility_smoke_retry_v1/manual_smoke_retry.sh
```

Only the initial sudo -v can prompt for credentials. Codex cannot supply them.
The helper validates frozen hashes before authentication, repeats noninteractive
authorization before services/actions and at capture launch, and reserves no
primary execution. On any failure preserve the session and stop. Do not rerun
or remove the reservation; a new attempt needs separate authorization.

Expected stages: integrity → human sudo validation → Zeek version/local port
checks → new private session → frozen owned services → loopback sensor readiness
→ ten serial actions and independent journal → SIGINT and confirmed closure →
STOP for custody and evidence-return continuation. No source/detector outcomes
are inspected during collection. Capture failure before action one runs zero
actions. Collection usually needs roughly four minutes under the frozen bounds.

Reserved smoke session (ignored, not created during handoff):
`data/lab_capture/20260915T004309Z-phase12d-r2-source-visibility-smoke-020c07bb6145`

Evidence class: PHASE12D_R2_SOURCE_VISIBILITY_SMOKE_NOT_PRIMARY.
Replay destination: `data/lab_replay_input/phase12d_r2/20260915T004309Z-phase12d-r2-source-visibility-smoke-020c07bb6145`.
No old session may be reused. PRIMARY_CAMPAIGN_TRIALS_EXECUTED = 0 always.
Automatic-retry policy = NONE.

## Optional pending permission custody — no smoke traffic

The closed permission session result is PASS. Its two unreadable files require
human privileged reads. This is incidental custody, not a source-visibility gate;
it does not block the smoke authorization. Preserve separate output outside the
original session with noclobber enabled (existing output means stop and retain it):

```sh
cd /home/whitehat/Desktop/evidence-first-soc
umask 077
set -C
/usr/bin/sudo -v
/usr/bin/sudo -n -- /usr/bin/true
/usr/bin/sudo -n -- /usr/bin/stat --printf='%n uid=%u gid=%g mode=%a size=%s\n' /home/whitehat/Desktop/evidence-first-soc/data/lab_capture/20260915T000730Z-phase12d-r1-permission/capture.pcap /home/whitehat/Desktop/evidence-first-soc/data/lab_capture/20260915T000730Z-phase12d-r1-permission/packet_filter.log > data/lab_capture/20260915T000730Z-phase12d-r1-permission-r2-custody.stat
/usr/bin/sudo -n -- /usr/bin/sha256sum /home/whitehat/Desktop/evidence-first-soc/data/lab_capture/20260915T000730Z-phase12d-r1-permission/capture.pcap /home/whitehat/Desktop/evidence-first-soc/data/lab_capture/20260915T000730Z-phase12d-r1-permission/packet_filter.log > data/lab_capture/20260915T000730Z-phase12d-r1-permission-r2-custody.SHA256SUMS
```

Return these private custody outputs for an append-only successor record. Do
not chown, chmod, edit, replace or analyze the incidental permission files.

## After the single smoke attempt

Preserve collection_state.json, capture_diagnostics.txt, owned_pids.json and all
private session files. Resolve any closure uncertainty before hashing. Follow
smoke_retry_contract.md and the unchanged
`experiments/phase12c/capture_permission_amendment_v1/custody_access_plan.md`.
Return that exact session's runtime evidence for custody/analysis continuation.
Add successor result artifacts without rewriting this authorization or either
historical record. Do not commit raw telemetry, private keys or sensitive values.
No Phase 12E command is authorized or supplied.
