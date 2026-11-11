# Phase 13C — Live Collection Amendment V3

## Status

**LIVE_002_INCOMPLETE_PRECOLLECTOR_SUDO_AUTHENTICATION.**

This amendment preserves `live-002` and defines a separately versioned `live-003` attempt after correction of a pre-collector operational authentication failure.

## Preserved live-002 attempt

The V2 controller successfully established its pre-collector clock baseline:

```text
status = PRECOLLECTOR_CLOCK_BASELINE_READY
sample_count = 2
```

The controller then attempted to start the pinned Tracee collector through its configured noninteractive sudo wrapper.

The preserved Tracee log contains only:

```text
sudo: interactive authentication is required
```

The sensor JSON file is zero bytes.

The preserved controller record reports:

```text
tracee_ready = false
clock_mapping_status = UNAVAILABLE
reference_engine_status = NOT_STARTED_OR_INCOMPLETE
source_reference_outcome_comparison = NOT_PERFORMED
collector_exit_code = 1
reason = ControllerStop: collector exited before ready
```

Because the noninteractive sudo wrapper failed before executing Tracee, `live-002` did not establish a running collector or capture session.

The corresponding status is:

```text
LIVE_SESSION_ATTEMPT = 2
PRECOLLECTOR_CLOCK_BASELINE = READY
TRACEE_EXECUTED = FALSE
TRACEE_READY = FALSE
CALIBRATION_OPENAT = 0
REFERENCE_HELPER_LAUNCHES = 0
MEASURED_REFERENCE_OPENAT = 0
LIVE_BINDING = NOT_TESTED
VERIFIED_LIVE_SOURCE_REFERENCE_PAIRS = 0
OUTCOME_COMPARISON = NOT_PERFORMED
SESSION_RESULT = INCOMPLETE_PRECOLLECTOR_SUDO_AUTHENTICATION
```

No source/reference outcome is inferred.

## Preservation

The original guest directory remains:

```text
/home/whitehat/efs-phase13c-live-002
```

The preserved Arch archive is:

```text
/home/whitehat/Desktop/efs-phase13c-live-002-preserved.tar
```

SHA-256:

```text
6c1eeec8d34abae5ec7081ff0db294ad6de469de2db8205b0f3e08d0faf9bf31
```

Neither preserved copy is to be deleted, rewritten, or relabeled as completed evidence.

## Cause classification

`live-002` is classified as a **pre-collector operational authentication failure**.

The V2 clock-baseline correction succeeded. The failure occurred because the controller invokes the collector using `sudo -n`, while the Ubuntu guest did not have a valid cached sudo credential at the time of collector launch.

This is not evidence of:

- Tracee incompatibility;
- collector/eBPF initialization failure;
- failed syscall collection;
- reference-helper failure;
- source/reference disagreement;
- IDS or IPS efficacy.

## Live-003 procedure

`live-003` is a new versioned attempt.

No controller algorithm or evidence-selection rule is changed for `live-003`.

Immediately before controller execution, the Ubuntu guest will establish and verify its sudo timestamp using:

```text
sudo -v
sudo -n true
```

The authentication check and controller execution will occur consecutively in the same guest session.

All V2 measurement controls remain unchanged:

- pre-collector clock baseline before Tracee startup;
- pinned Tracee v0.24.1;
- exact numeric `openat` selector;
- same-session outcome-blind calibration;
- maximum two reference-helper attempts;
- zero helper retries;
- outcome-blind binding;
- no source selection by return value or reference agreement;
- bounded evidence and session limits;
- explicit missing/ambiguous/incomplete outcomes.

If `live-003` encounters another stop condition, that condition is preserved and no additional session is automatically authorized.
