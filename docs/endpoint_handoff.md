# Finite completed Tracee segment handoff

This application integration uses a trusted, operator-controlled local inbox. It does
not collect telemetry, listen on a network, run a daemon, authenticate a remote sender,
or measure detection accuracy. Digests bind bytes; they do not prove producer identity,
collector correctness, collection completeness, or authorization. Only the explicit
operator configuration approves source/boot/collector-session contexts. Record and
producer-sidecar assertions do not create that approval.

## Commands and publication

```sh
.venv/bin/soc --data-dir STORE endpoint-handoff accept INBOX \
  --config tests/fixtures/endpoint-handoff/operator-config.json \
  --rules tests/fixtures/endpoint-routing/watchlist.json
.venv/bin/soc --data-dir STORE endpoint-handoff replay ACCEPTANCE_RECEIPT
.venv/bin/soc --data-dir STORE candidate explain CANDIDATE_ID
.venv/bin/soc --data-dir STORE endpoint replay ROUTING_MANIFEST
```

The producer writes a flat `SEGMENT.partial/` directory containing exactly
`manifest.json` and `tracee.jsonl`, closes both files, and atomically renames the directory
on the same filesystem to `SEGMENT.ready/` **last**. Published directories and files must
then remain unchanged. Do not write directly into `.ready`, reuse a published segment
identity for new data, or use hard links. Non-ready entries are reported INCOMPLETE and
never opened for ingestion. This is a publication convention for cooperative local
producers, not proof that arbitrary concurrent writers obey it.

Segment IDs use 1–80 ASCII letters/digits/underscore/dot/hyphen, starting with a letter
or digit. Names and JSON are inert data. No shell command or rule text is executed.
All inbox directory components are opened without following symlinks. Ready directories
are pinned through directory descriptors; files must be regular files with one link.
Symlinks, hard links, special files, extra files, and alternate/path-traversing source
filenames are rejected. Reads are bounded and compare file size/mtime/ctime before and
after. SHA-256 and declared size/count are checked against the buffered bytes. Those
same bytes are published to existing endpoint storage before normalization. A later
inbox change cannot change the bytes routed in that attempt.

## Required formats

`schemas/endpoint_inbox_config.schema.json` defines operator configuration. Example:

```json
{
  "schema_version": "endpoint-inbox-config/1.0.0",
  "sources": [{
    "source_id": "synthetic-source",
    "source": "tracee",
    "source_profile": "tracee-v0.24.1-openat-numeric",
    "host": "synthetic-guest",
    "boot": "synthetic-boot",
    "collector_session": "synthetic-session",
    "sensor": "synthetic-sensor"
  }]
}
```

Optional network_namespace and clock_error_ns retain the existing Scope meanings.
The configuration supports up to 100 unique source_id/boot/collector_session tuples;
list another approved tuple explicitly for another boot/session. The source profile
must be the existing pinned Tracee numeric-openat profile. No receiver hostname, boot,
wall clock, cwd, /proc or workspace context is substituted.

`schemas/endpoint_segment.schema.json` defines the producer manifest:

```json
{
  "schema_version": "endpoint-segment/1.0.0",
  "publication": "COMPLETE",
  "source_id": "synthetic-source",
  "source": "tracee",
  "source_profile": "tracee-v0.24.1-openat-numeric",
  "boot": "synthetic-boot",
  "collector_session": "synthetic-session",
  "segment_id": "synthetic-001",
  "file": "tracee.jsonl",
  "byte_length": 0,
  "sha256": "REPLACE_WITH_SHA256_OF_EXACT_JSONL_BYTES",
  "record_count": 0
}
```

The zero counts/hash placeholder above must be replaced with actual positive integer
counts and a 64-character lowercase SHA-256. Complete JSONL ends with a newline; record
count is the number of physical newline-terminated records, including any malformed
records. See the fully populated, clearly synthetic directories in
`tests/fixtures/endpoint-handoff/*.ready`. The `/lab/efs-demo/protected.txt` pathname is
only a fixture value. That file is neither created nor opened.

Unknown keys, duplicate JSON keys, non-integer/bool counts, unsupported profiles,
unapproved scope tuples, wrong size/digest/count, and incomplete final lines are
rejected. Existing endpoint normalization/routing still emits diagnostics for malformed
record contents; a segment integrity acceptance is not a claim that every observation
is supported. The existing adapter's 1 MiB per-record byte limit also applies; an adapter
failure yields FAILED with a retained reservation rather than an acceptance.

## Bounds and reports

All limits are explicit CLI options, validated by `schemas/endpoint_handoff_limits.schema.json`:

| Option | Default | Maximum |
|---|---:|---:|
| --max-inbox-entries | 1000 | 10000 |
| --max-segments | 10 | 100 |
| --max-segment-bytes | 8388608 | 16777216 |
| --max-segment-records | 1000 | 5000 |
| --max-batch-bytes | 33554432 | 67108864 |
| --max-batch-records | 5000 | 10000 |

Each must be at least 1. Operator config, rules and each producer manifest are capped
at 64 KiB. At most three child directory entries are inspected to enforce the two-file
layout. Discovery stops after max-inbox-entries + 1: if exceeded, the entire invocation
is deferred without processing any segments, because the complete sorted inventory is
unknown. The report explicitly marks unseen entries UNKNOWN; select a smaller inbox.
Otherwise discovered names are sorted. max-segments counts attempts at ready entries,
including rejections and duplicates. Oversized individual segments are REJECTED; work
beyond segment/batch allowances is DEFERRED. Failed reads consume declared byte/record
allowances. Actual counts must agree before parsing/routing; forged lower counts cannot
increase records ingested. Reports distinguish source_byte_budget_charged,
record_budget_charged, and successfully returned source_bytes_read. Physical records
are never silently truncated, and inbox files are never removed or renamed by acceptance.

The JSON stdout and immutable `STORE/endpoint-handoff/reports/handoff_report_HASH.json`
list ACCEPTED, DUPLICATE, CONFLICT, REJECTED, DEFERRED, INCOMPLETE, or FAILED for each
known entry. Exit status is 1 if an entry is REJECTED/CONFLICT/FAILED, otherwise 0.
Global configuration/lock/publication errors return a CLI error; no acceptance is implied
by an absent report. An acceptance report can contain both successful and unsuccessful
entries. There is no automatic drain loop: after deferral the operator selects/splits an
inbox, changes the explicit budget, or makes another deliberate invocation. Accepted
inbox entries continue to consume verification budgets on redelivery.

## Identity, persistence and recovery

Segment identity is source_id + boot + collector_session + segment_id, independent of
its content. Its reservation binds the validated manifest and the approved source
context. Different bytes or approved context under that identity produce CONFLICT;
this also applies to a reservation left by an unsuccessful attempt. Malformed/unverified
redelivery is rejected before reserving identity. Changing boot/session changes the
identity. Two segments keep distinct native capture scopes (`segment:SOURCE:SEGMENT`),
and repeated records at different byte offsets keep distinct physical record IDs.
Existing process scope uses the approved host/boot/collector session; segment metadata
is retained in native locators and acceptance receipts.

Identical semantic segment redelivery under the same exact rule bytes yields DUPLICATE
and the same Candidate/case IDs after verifying the saved acceptance. Whitespace changes
in a producer manifest do not duplicate the segment; its first exact sidecar snapshot is
preserved. Different exact rule bytes produce a separate routing bundle and acceptance
receipt under the same segment reservation. This is rerouting, not a new physical segment.
No outcome verdict or investigation result is inferred from acceptance itself.

The handoff directly reuses endpoint CLI snapshot/replay, native adapter/Scope/ProcessIndex,
policy route, claim validator and existing Candidate indexes/viewers. It does not modify
those endpoint ingestion/routing functions or their pinned implementation hashes.
A narrow atomic artifact publisher is needed because the existing Store.immutable_write
writes directly to a final pathname and an interrupted write could leave a conflicting
partial file. The handoff publisher writes/fsyncs a private temporary file, then links it
atomically to the final name without overwrite, verifies an existing identical artifact,
and fsyncs the directory. It uses existing canonical JSON, identity and strict parsing
utilities. A nonblocking advisory flock serializes **handoff invocations** per store;
other commands do not participate in that lock. Inbox, config and output store are
operator-controlled; simultaneous external store mutation is outside the guarantee.

A RESERVED marker is published before endpoint artifacts. It is not acceptance. Source,
input manifest, rule snapshot, routing manifest, cases, Candidate indexes and config
snapshot are persisted before routing replay verifies them. A per-rule acceptance receipt
is the final commit marker (`schemas/endpoint_segment_acceptance.schema.json`). Only then
is ACCEPTED returned. On a persistence failure the report says FAILED and the source
inbox is retained. Retrying the same inputs reuses/verifies complete immutable artifacts
and finishes the receipt; `reservation_reused` records reservation reuse, including
rerouting. A corrupt/conflicting pre-existing artifact is reported rather than overwritten.
If the process is interrupted before the receipt, reprocessing resumes from the reservation.
An interruption after receipt publication but before stdout/report is recovered as DUPLICATE.
A directory-fsync error after linking the receipt can leave a visible marker despite a
failed invocation; reprocessing verifies that marker before reporting DUPLICATE.

This provides idempotent logical artifacts and recoverable local commit markers on the
supported POSIX filesystem. It does **not** guarantee universal exactly-once delivery,
transactions across every file, crash-proof durability, or detection of replacement of
all artifacts and their trust roots. A crash may leave an unused `.handoff-*` temporary
file; it is never considered evidence or acceptance, and no automatic cleanup occurs.
Acceptance replay checks receipt identity, handoff implementation, archived operator
config and producer manifest, reservation, captured scope/count/digest, existing endpoint
input/routing/rule/case replay, and Candidate indexes. Preserve the complete store for
relocation/replay, not an isolated receipt. Endpoint candidate explanations and endpoint
routing replay remain available using existing commands.

INVESTIGATE remains a policy match, RETAIN remains a non-selection by this policy, and
OPEN_RETURNED_FD support/refutation/insufficiency remains separate. Relative source paths
remain unresolved. There are no response actions.

## A separately scoped future handoff test (not executed)

Approve one guest/boot/collector-session tuple and one already completed guest Tracee
segment. Transfer that closed two-file publication through an independently approved
transport into a local `.partial` directory; verify transfer custody, then rename to
`.ready`. Invoke one bounded accept, replay its receipt and recover one Candidate's
source bytes. Redeliver the same segment and confirm DUPLICATE with unchanged logical
IDs. This would exercise guest-to-application delivery and identity/custody handling,
not detection accuracy, new collection, or prevention effectiveness.
