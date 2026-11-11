# Phase 13C — Minimal openat outcome reference V1

**REFERENCE_HELPER_TESTED_PAIRED_SENSOR_VALIDATION_PENDING.**
This is model-assisted measurement-harness engineering, not research success,
live adapter validation, independent human adjudication or adaptive-retrieval value.

Starting state: clean `phase13b/claim-evidence-protocol`,
`4dbc250b3977403b63f5076daaec7250c4db4723`. Work is on
`phase13c/minimal-outcome-reference`. Historical contracts, experiments, source
adapters and routing code remain unchanged. The Phase 13B findings remain
`INSPECTED_SAMPLE_LACKS_REQUIRED_REFERENCE_OR_SEMANTICS` and
`FIXED_LOOKUP_SUFFICIENT_FOR_AUDITED_TASKS` (static assessment).

Built:

- [Native helper](../../../scripts/phase13c/openat_reference.c): one explicit libc
  `syscall(SYS_openat, dirfd, "target", O_RDONLY|O_CLOEXEC|O_NOFOLLOW, 0)` per
  measured invocation, without retries, high-level substitution, creation or truncation.
- [Supervisor and validator](../../../src/evidence_first_soc/reference_openat_v1.py):
  private setup/control and receipt pipes, a pre-call lifetime handshake, bounded
  receipt parsing, source/binary hashes and an outcome-free binding allowlist.
- [Focused tests](../../../tests/unit/test_reference_openat_v1.py): actual returns,
  lost logging, malformed receipts, isolation, path/ownership checks and safe cleanup.

The helper creates its own mode-0700 random workspace under `/tmp`, retains a
directory FD and accepts no target pathname argument. Setup creates an empty target
or leaves it absent before the measured interval. The helper records the actual
libc return and immediately saved errno, then closes any returned FD without reading
or writing through it. Descriptor-relative cleanup checks ownership and inode/device
identity and never recursively deletes a supplied path. The supervisor rejects root,
changed effective IDs and effective/permitted/ambient capabilities. Build and receipt
outputs are new private directories/files; existing paths are not overwritten.

The final build used the existing GCC `cc` 16.2.1 on Linux x86_64 with warnings as
errors and stack protection. Exact compiler identity, libc, command, source and
binary hashes are recorded in [validation_results.json](validation_results.json).
No compiler or tracing dependency was installed. The helper's libc result is
distinct from the pinned sensor's kernel negative-error representation; the
[reference contract](reference_contract.md) specifies conditional normalization.

Validation comprised two new-test passes and one relevant historical-test pass:

| Pass | Result | Helper launches | Measured openat calls |
|---|---|---:|---:|
| Initial focused tests | 1 passed, 21 failed; pre-call `/tmp` owner check rejected sandbox mapping | 4 | 0 |
| Corrected focused tests | 22 passed | 4 | 3 |
| Existing `tests/unit/test_endpoint_v1.py` | 60 passed, 2 existing deprecation warnings | 0 | 0 |

The first pass's generated summary incorrectly hardcoded three measured calls. Its
raw artifacts are preserved; this report corrects that count to zero using empty
receipt channels, native exit 65 and the pre-call source path. The fixture counter
was corrected before the second pass. The final pass includes one rejected extra
path argument before setup and three controlled runs: success, explicit ENOENT,
and deliberate receipt-channel failure after the measured call. Only two complete
outcome receipts exist. The lost receipt remains UNKNOWN, regardless of intended
condition or helper exit. Its call count uses the native post-call exit-74 path;
that is engineering accounting, not a recovered outcome or sensor observation.

All runtime artifacts remain ignored under
`build/phase13c/minimal_outcome_reference_v1/`, labeled
`REFERENCE_HELPER_SELFTEST_ONLY`. They are development material, never paired sensor
data or held-out evidence. No new sensor-shaped JSON was manufactured. Historical
endpoint tests continue to use their explicitly synthetic fixtures. No full suite,
historical campaign or analysis was run. JSON, links, hashes, staged scope and
historical preservation were checked separately.

The exact remaining measurement gap is **real paired Tracee evidence with a
defensible outcome-blind operation binding**. The pinned source definitions were
rechecked against their previously recorded hashes. That verifies the design pin,
not a running collector configuration. The public audit sample's wrapper and
symbolic-argument incompatibility remain unresolved and were not reinterpreted.

One immediate recommendation: **prepare and verify the isolated-guest prerequisites
for the proposed single three-minute, two-invocation source check** described in the
contract. Guest readiness, pinned numeric-argument event configuration, boot/PID
placement and bounded clock mapping must be established before separately authorized
collection. This task performs none of that setup or collection and schedules no
repeat campaign. Choosing a tiny project reference pair does not establish the
absence of suitable public datasets.

```text
REFERENCE_HELPER_SELFTEST_INVOCATIONS=8
MEASURED_OPENAT_SELFTEST_INVOCATIONS=3
NEW_SENSOR_CAPTURE_SESSIONS=0
LIVE_TRACEE_COLLECTION=NOT_TESTED
LIVE_BINDING=NOT_TESTED
VERIFIED_LIVE_SOURCE_REFERENCE_PAIRS=0
HELD_OUT_RESEARCH_EPISODES_EVALUATED=0
ADAPTIVE_RETRIEVAL_BENEFIT=NOT_ESTABLISHED
EXPERIMENTAL_MODEL_CALLS=0
ATTACK_EXECUTION=0
CONTAINMENT_ACTIONS=0
```
