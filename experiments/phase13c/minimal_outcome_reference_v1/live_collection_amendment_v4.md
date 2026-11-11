# Phase 13C — Live Collection Amendment V4

## Status

**LIVE_003_INCOMPLETE_PRECOLLECTOR_SUDO_SESSION_INTEGRATION.**

This amendment preserves `live-003` and defines a separately versioned `live-004` attempt after correction of a controller/sudo session-integration defect.

## Preserved live-003 attempt

Before controller launch, the Ubuntu guest successfully established a sudo credential and verified noninteractive use:

```text
SUDO_READY
```

The V2 controller also successfully established its pre-collector clock baseline.

The controller subsequently attempted to start the pinned Tracee collector through:

```text
sudo -n
```

The preserved Tracee log contains only:

```text
sudo: interactive authentication is required
```

After controller termination, the same interactive guest shell still successfully executed:

```text
sudo -n true
```

with exit status zero.

The preserved controller result reported:

```text
tracee_ready = false
clock_mapping_status = UNAVAILABLE
reference_engine_status = NOT_STARTED_OR_INCOMPLETE
source_reference_outcome_comparison = NOT_PERFORMED
collector_exit_code = 1
reason = ControllerStop: collector exited before ready
```

The sensor JSON file is zero bytes.

Therefore:

```text
LIVE_SESSION_ATTEMPT = 3
PRECOLLECTOR_CLOCK_BASELINE = READY
TRACEE_EXECUTED = FALSE
TRACEE_READY = FALSE
CALIBRATION_OPENAT = 0
REFERENCE_HELPER_LAUNCHES = 0
MEASURED_REFERENCE_OPENAT = 0
LIVE_BINDING = NOT_TESTED
VERIFIED_LIVE_SOURCE_REFERENCE_PAIRS = 0
OUTCOME_COMPARISON = NOT_PERFORMED
SESSION_RESULT = INCOMPLETE_PRECOLLECTOR_SUDO_SESSION_INTEGRATION
```

No source/reference outcome is inferred.

## Preservation

The original guest directory remains:

```text
/home/whitehat/efs-phase13c-live-003
```

The preserved Arch archive is:

```text
/home/whitehat/Desktop/efs-phase13c-live-003-preserved.tar
```

SHA-256:

```text
810d5182e0682a680f5d579411ca4b8bebf5d7b76afe90ff9c90a635198b23fd
```

Neither preserved copy is to be deleted, rewritten, or relabeled as completed evidence.

## Cause classification

`live-003` is classified as a **controller/sudo session-integration defect occurring before collector execution**.

The interactive guest shell retained a valid noninteractive sudo credential, while the collector launcher created by the V2 controller could not use that credential.

This is not evidence of:

- Tracee incompatibility;
- eBPF initialization failure;
- failed syscall collection;
- reference-helper failure;
- source/reference disagreement;
- IDS or IPS efficacy.

## Controller V3

A separately versioned controller was prepared:

```text
scripts/phase13c/paired_collection_controller_v3.py
```

SHA-256:

```text
da421441ce9651f67c2d75cb4010ce7508ec115230f6da8b351ec6588338720c
```

V3 preserves the collector in the invoking terminal/session context while assigning it a separate process group for bounded shutdown.

The following controls remain unchanged:

- pre-collector clock baseline before collector startup;
- pinned Trace
