# Phase 13C — Live Collection Amendment V2

## Status

**LIVE_001_INCOMPLETE_CONTROLLER_CLOCK_INITIALIZATION.**

This amendment preserves the first attempted live collection session and defines the conditions under which a separately versioned `live-002` attempt may be conducted after correcting an instrumentation defect.

It does not reinterpret `live-001` as a Tracee failure, a reference-helper failure, a source/reference disagreement, or a completed feasibility pair.

## Preserved live-001 attempt

The first bounded live collection attempt used the reviewed Phase 13C controller and the pinned Tracee v0.24.1 collector.

The preserved controller failure record reported:

```text
clock_mapping_status = UNAVAILABLE
tracee_ready = false
reference_engine_status = NOT_STARTED_OR_INCOMPLETE
source_reference_outcome_comparison = NOT_PERFORMED
reason = ControllerStop: insufficient clock samples
session_seconds = 0.002267722999022226
```

The preserved sensor files were both zero bytes:

```text
sensor/tracee.jsonl = 0 bytes
sensor/tracee.log   = 0 bytes
```

No calibration evidence, reference receipts, helper binding artifacts, or completed session result were produced.

The corresponding measurement status is therefore:

```text
LIVE_SESSION_ATTEMPT = 1
TRACEE_READY = FALSE
CLOCK_MAPPING = UNAVAILABLE
CALIBRATION_OPENAT = 0
REFERENCE_HELPER_LAUNCHES = 0
MEASURED_REFERENCE_OPENAT = 0
LIVE_BINDING = NOT_TESTED
VERIFIED_LIVE_SOURCE_REFERENCE_PAIRS = 0
OUTCOME_COMPARISON = NOT_PERFORMED
SESSION_RESULT = INCOMPLETE_CONTROLLER_CLOCK_INITIALIZATION
```

No operation outcome is inferred from this failure.

## Preservation

The original guest directory remains:

```text
/home/whitehat/efs-phase13c-live-001
```

A tar archive was copied to the Arch host as:

```text
/home/whitehat/Desktop/efs-phase13c-live-001-preserved.tar
```

Archive SHA-256:

```text
27cc98e6de994c85fd16c8798c9b51ea66ad340d4e825d810a4b94abc77a62e1
```

The preserved archive contains the session control records, custody manifest, empty Tracee sensor files, and `session_failure.json`.

The original guest session directory and preserved Arch archive must not be deleted, rewritten, or relabeled as completed evidence.

## Cause classification

Review of the controller established an initialization race in the clock-monitor gate.

The controller started the clock-monitor thread and then could evaluate clock readiness before the monitor had accumulated the required minimum of two samples. The resulting `insufficient clock samples` stop occurred before Tracee readiness was established and before calibration or reference-helper execution.

This is classified as a **controller instrumentation defect**.

It is not evidence of:

- Tracee incompatibility with the guest kernel;
- failed `openat` collection;
- reference-helper failure;
- source/reference disagreement;
- IDS or IPS efficacy;
- successful or failed attack detection.

## Controller V2

A separately versioned controller source was prepared:

```text
scripts/phase13c/paired_collection_controller_v2.py
```

SHA-256:

```text
c71d65e6e01479b7e0be742a21fdd5cfda23a11810c57b722dc3886b6a0f686e
```

V2 introduces an explicit pre-collector clock-baseline barrier:

```text
start clock monitor
→ require at least two valid clock samples
→ persist precollector clock baseline
→ only then permit collector startup
```

If that baseline cannot be established, V2 must stop before starting a collector session.

The following controls remain unchanged:

- pinned Tracee v0.24.1 source/profile;
- exact numeric `openat` selector;
- same-session clock calibration before helper execution;
- maximum two reference-helper attempts;
- zero helper retries;
- evaluator-private preparation order and outcomes;
- outcome-blind source binding;
- missing and ambiguous evidence remain explicit;
- no selection by `returnValue` or agreement with the reference;
- evidence and expanded-data budgets remain bounded.

The V2 offline suite passed 40 tests, including explicit verification that the clock baseline is established before collector startup.

## Authorization semantics for live-002

A future `live-002` session is not a continuation or replacement of `live-001`.

It is a **new versioned feasibility attempt after correction of a documented pre-measurement instrumentation defect**.

Its purpose is not to fill a favorable outcome quota.

Before `live-002` begins:

1. `live-001` remains preserved and classified as incomplete.
2. V2 source identity is verified on the guest.
3. The current guest boot, kernel, namespaces, helper, reference module and pinned collector are recorded.
4. V2 `--plan` completes without collection.
5. The intended output path for `live-002` is new and unused.
6. No previous Tracee/controller/helper process remains running.
7. The controller must establish its pre-collector clock baseline before starting Tracee.

If `live-002` experiences instrumentation failure, missing reference evidence, ambiguous binding, budget exhaustion, or another protocol stop condition, that condition is preserved as the result. No additional session is automatically authorized.

## Interpretation boundary

Even if a future `live-002` produces two uniquely bound and reference-consistent source/reference pairs, the result remains a minimal feasibility result for two controlled `openat` invocations.

It does not by itself establish:

- IDS detection efficacy;
- IPS prevention efficacy;
- general Tracee completeness;
- LLM investigation benefit;
- adaptive-retrieval benefit;
- statistical superiority;
- general robustness.

Those remain separate research questions.