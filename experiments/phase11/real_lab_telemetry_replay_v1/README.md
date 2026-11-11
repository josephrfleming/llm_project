# Phase 11 — saved real-lab telemetry replay V1

The input gate stopped this phase: **REAL_LAB_INPUT_STATUS = MISSING**.
The designated `data/lab_replay_input/` did not exist at initial inspection.
Empty source-family directories have now been prepared under the existing
`data/` Git ignore rule. No other home directories were searched for telemetry.
No dataset was fabricated and no real telemetry was ingested.

Starting HEAD: `5bbfa9948716a886076e173c56b057bcb55a29a5`.
Branch: `phase11/real-lab-telemetry-replay`.
The Phase-10 tag resolves to that HEAD. This documentation/audit change is one
local commit; its parent identifies the baseline without a self-referential hash.
No push. Historical code, tests, fixtures and experiment artifacts remain unchanged.

`REAL_LAB_REPLAY = NOT_EVALUATED` and `REAL_LAB_DATA = NOT_EVALUATED`.
These are explicit missing-input sentinels, not additional scientific verdicts:
none of PASS, PASS_WITH_MATERIAL_LIMITATIONS or FAIL is supported without a
replay, and no data-label category can be assigned to an absent collection.
JSON measurement fields are null with status NOT_EVALUATED; they are not zero
failure rates or evidence of successful validation. Files/records ingested are
actually zero. The accompanying result files reserve the requested report layout.
No replay/import mechanics were added; implementation is deferred at the input gate.

## Supplying saved input locally

Place copies of already-saved files in the appropriate directory:

- `data/lab_replay_input/suricata/`: EVE JSON records.
- `data/lab_replay_input/zeek/`: JSON-formatted logs, not Zeek TSV.
- `data/lab_replay_input/wazuh/`: Wazuh JSON event exports.
- `data/lab_replay_input/sysmon/`: compatible JSON event exports, not binary EVTX.

The existing Phase-1 reader accepts UTF-8 JSONL with one object per physical
line. Preserve original bytes even for arrays, multiline exports, invalid JSON,
unsupported types or format variants; these require typed audit dispositions,
not silent rewriting. Do not edit authoritative files to satisfy the adapters.
Do not use symbolic links to inputs outside the designated area.

Optionally supply `data/lab_replay_input/acquisition.json` as local metadata,
with a `files` array containing `relative_path`, `source_family`, `sensor_id`,
`acquisition_description`, and any known clock/timezone information and labeling
provenance. Keep metadata separate from telemetry records. Do not include
credentials. Missing clock or acquisition metadata must remain unknown.
An adapter's acceptance of an export is not evidence that all its fields map.

## Custody and privacy requirements for the resumed replay

Before parsing, capture each file's family, relative path, exact byte length,
SHA256, modification timestamp, physical line count and acquisition metadata.
Record framing determines record counts separately; blank/malformed lines must
not disappear. Bind a dataset ID to sorted file paths, families, sizes and hashes
using the protocol in input_manifest.json. Record the frozen adapter commit/hash.

Keep the complete custody manifest, storage, diagnostic details, normalized
records, case views and raw disclosure samples in a gitignored local work area
such as `data/lab_replay_work/`. Paths and unknown JSON keys can themselves contain
sensitive text: tracked reports should use opaque file/record IDs and safe
aggregate categories. Keep a local mapping back to exact source references.
If a probable secret is encountered, flag its local record/field reference without
copying the value into reports or exception output. Never modify authoritative
raw records. Inspect any report content before staging; Git ignore is only a
boundary for untracked files, not a secret detector.

The existing reader stores each physical line before parsing. Its raw identity
includes source, sensor, absolute path, byte offset and line hash, preserving
separate identical occurrences at different offsets. A stable input location is
therefore necessary for existing ID replay. Ingest timestamps also need explicit
reproduction treatment; do not claim byte-identical replay by hiding differences.
Parsing can raise an aggregate RecordError after custody preservation. The future
wrapper must enumerate every occurrence and use typed accepted, partial,
malformed and unsupported dispositions without echoing raw parser exceptions.
The current normalizer retains the complete parsed object in `original_fields`;
measure preservation and unmapped field paths before adding any mappings.

After replay, rehash every input and verify raw offsets/lengths/hashes for derived
records and relationships. Verify no input/work files are tracked and no probable
secret values entered tracked reports. No inputs exist for these checks today.

## Frozen evaluation sequence after input becomes available

Run existing Phase-1 normalization first, INDEXED_V1 routing, Phase-10
GraphContext, ANCHOR_GATED_SOFT_PROMOTION, Phase-5 context, deterministic next
evidence, deterministic claims and optimized Phase-9 validation unchanged.
Measure actual field and unknown-field coverage by sensor and event family;
clock precision, offsets and ordering; identity strengths; Sigma missing-field
outcomes; routing reasons; graph relations and provenance; case fragmentation,
overconnection and context growth. Freeze typed failures before any adapter or
policy work. Isolate any correctness repair necessary to complete replay.

Use genuine first approximately 100/1,000/5,000 records and the complete dataset
where bounded resources permit, reporting actual sizes with no duplication.
Measure each requested pipeline stage, snapshot preparation, total wall time,
events/sec and peak RSS. Keep rendering and full raw views local. Deterministically
sample small, singleton, context-heavy, identity/clock-uncertain and large cases
where present; verify all six disclosure levels, pagination and exact references.
Classify next-evidence availability mechanically. Do not infer suggestion quality,
analyst usefulness or detection accuracy/precision/recall/F1 from unlabeled data.
Compare observed assumptions to Phase 10 only after real measurements exist.

PROVIDER_CALLS = 0. ATTACK_EXECUTION = 0. CONTAINMENT_ACTIONS = 0.
Never execute telemetry command lines, contact log destinations, launch emulation,
change hosts/accounts/firewalls or call a provider. A controlled campaign requires
a separately authorized phase.

Validation and preservation evidence is recorded in integrity_manifest.json.
Historical regression tests are synthetic engineering checks, not real-lab replay.
