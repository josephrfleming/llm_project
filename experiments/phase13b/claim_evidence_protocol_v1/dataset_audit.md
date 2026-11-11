# Bounded dataset and reference audit — 2026-09-15

**Result: DATA_AUDIT_INCOMPLETE.** Documentation and selected source-code bytes were
inspected; no public corpus telemetry sample was successfully verified. This audit
cannot certify sufficiency or absence of outcome references. Access failure is not
evidence of nonexistence. No downloaded program was executed, dataset ingested,
model called, or historical experiment rerun. Downloaded material is local/ignored.
The decision manifest records exact revisions, byte sizes and SHA-256 hashes of
local inspected documentation and source files; these are not corpus sample hashes.

## Existing project evidence

**Phase 13A**, repository revision `4b9247479c63d2a3d12aed8477ac5b7322d84295`:
[report](../../phase13a/endpoint_outcome_evidence_v1/README.md),
[source contract](../../phase13a/endpoint_outcome_evidence_v1/source_contract.md),
[fixture declarations](../../../tests/unit/test_endpoint_v1.py), and
[demo source](../../../src/evidence_first_soc/endpoint_v1/demo.py).
Inspected tracked reports and source declarations, not a new fixture run or live
capture. The selected Tracee native profile is v0.24.1 at
`b40e7f3f89ade93b7f480b9007ab8aafeb978472`. Repository-local project-authored fixtures
are accessible; upstream Tracee pin provenance remains as Phase 13A recorded, not
newly reverified upstream in this task. No public redistribution license is inferred
for these project fixtures beyond repository-local use.

Fields include scoped PID/entity/thread identities, entry/hook epoch timestamps,
raw occurrence locators, typed args and actual syscall return values. The test table
explicitly covers request-only exec, execution hook, successful/failed openat,
connect zero/refusal/in-progress/already-in-progress, zero read, partial transfers,
restart and conflicting quantities. Other tests cover missing return, identity
collision, duplicates, tampering and pagination. These are authored mechanism cases,
not 36 independently referenced episodes or naturally matched live outcomes. The
23-row demo is also synthetic and covers a small repeated event pattern.

Role: **implementation tests/development only**. Collection independence:
NOT_INDEPENDENT (no actual collection); adjudication independence: NOT_INDEPENDENT;
combined category **NEITHER** for scientific live validation. Literal expected
values can independently check code paths without becoming an independent observation
of reality. Informative test names, synthetic paths and source-order patterns would
leak condition labels; strip/neutralize these in any future policy-facing context.
Group by generating test mechanism/workload, not renamed records. Source semantics
fit the selected claims; missing piece is independent live outcome reference and
natural acquisition difficulty, not a new adapter.

**Phase 12E**, [final report](../../phase12e/four_family_controlled_validation_result_v1/README.md)
and [limitations](../../phase12e/four_family_controlled_validation_result_v1/limitations.md):
inspected public tracked derivatives only. Historical controlled network receipts
and Zeek evidence establish the frozen network predicate endpoint, not exact Tracee
process/operation/lifetime bindings for these three claims. No raw telemetry or
receipts were reread. Role: **unsuitable as primary data for the selected endpoint
claims**, useful historical design limitations. Independent collection of specific
endpoint references: UNKNOWN; independent human adjudication: NOT_INDEPENDENT per
report; combined category **UNKNOWN**, not independently adjudicated. No endpoint
records may be synthesized to retrofit this campaign. Its TCP partiality, fixed
recipes, missing total analysis time and lack of actual chunk crossings are retained.

## Trace2ATT&CK

Primary source: Lupinacci, Arena, Blefari and Furfaro,
[A Graph-Based Approach for Mapping Kernel-Level Telemetry to MITRE ATT&CK,
arXiv:2609.12841v1](https://arxiv.org/html/2609.12841v1), dated 11 September 2026.
Verified paper identity and inspected dataset/implementation/results text and
outgoing artifact leads. It reports 347 Linux Atomic tests and roughly 29.8 GB of
Tracee logs. This is a reported corpus, not a verified download. No author corpus
URL/revision/license or raw sample was established from these bounded checks;
web search also did not establish an author release. Paper availability/license
is not dataset permission.

Role **UNRESOLVED**. Actual telemetry schema/version, operation/lifetime identity,
return semantics and independent syscall references: UNKNOWN. Atomic technique
labels and experiment success/failure are not operation truth. Required adaptation:
inspect a versioned raw sample and collector configuration, preserve native returns
and identity instead of treating graph edges as completions, then bind independent
operation receipts. Failed/incomplete/matched-operation/conflict coverage remains
UNKNOWN. Technique-bearing commands and test-directory names can leak labels;
group by Atomic workload/template lineage. Collection and adjudication independence
are both UNKNOWN, combined **UNKNOWN**. No inference that the corpus is unavailable
or unsuitable follows from the unverified access path.

## PIDSMaker and its derived event representation

Official [repository](https://github.com/ubc-provenance/PIDSMaker), inspected revision
`ae1e9fd42604c769c01b2eaed6fb7f65e27f3cac` (resolved main tree on audit date).
[License](https://github.com/ubc-provenance/PIDSMaker/blob/ae1e9fd42604c769c01b2eaed6fb7f65e27f3cac/LICENSE)
bytes confirm Apache-2.0 for the framework; this is not a blanket license for
underlying datasets. The official [download instructions](https://ubc-provenance.github.io/PIDSMaker/download-files/)
and [dataset documentation](https://ubc-provenance.github.io/PIDSMaker/datasets/)
were accessible. No installation, database restore or framework invocation occurred.

Inspected [E3 importer source](https://github.com/ubc-provenance/PIDSMaker/blob/ae1e9fd42604c769c01b2eaed6fb7f65e27f3cac/dataset_preprocessing/darpa_tc/create_database_e3.py),
not an actual event sample. It reads CDM18 Subject UUID/command/path and Event UUID,
subject/object UUID, type and timestampNanos; stored event rows have source/destination
hash/index, relation, event UUID and timestamp. The inspected event projection does
not store a syscall return or independent result receipt. Parser success/failure
counters concern parsing, not the observed operation. Minimum adaptation is return
and operation-binding preservation from original provider-specific raw events,
with source locators and reference linkage. A graph edge alone cannot recover a
field discarded upstream. This finding applies to this inspected E3 importer, not
all PIDSMaker versions/backends or all raw DARPA records.

The [ground-truth README](https://github.com/ubc-provenance/PIDSMaker/blob/ae1e9fd42604c769c01b2eaed6fb7f65e27f3cac/Ground_Truth/orthrus/readme.md)
contains attack-level success/partial/failure descriptions and removed scenarios.
Those documented examples demonstrate scenario diversity and selection, not matched
operation-return coverage or independent syscall adjudication. No individual ground-
truth labels or raw examples are copied here. Runtime outcome/conflict coverage is
UNKNOWN; same-template matched states are unverified. Reference collection independence
for selected claims: UNKNOWN; adjudication independence: UNKNOWN; combined **UNKNOWN**.
Role: **external stress-check candidate**, derived E3 event projection alone
**unsuitable for primary outcome study**. Meaningful groups are engagement, host,
attack/workload lineage and related benign background, not edges or time slices.
Scenario names, ground-truth files, command labels and split conventions pose leakage.

## Underlying DARPA Transparent Computing data

Official release repository revision
`244ae2401032ce92ac3b72f49b8039cae67d60d6`:
[E3 release manifest](https://github.com/darpa-i2o/Transparent-Computing/blob/244ae2401032ce92ac3b72f49b8039cae67d60d6/README-E3.md)
and [E5 release manifest](https://github.com/darpa-i2o/Transparent-Computing/blob/244ae2401032ce92ac3b72f49b8039cae67d60d6/README.md).
Both inspected as source bytes; both state public-domain release and warn of
prototype imperfections. E3 names CDM18.avdl/TCCDMDatum.avsc; E5 names CDM20.avdl.
These are **manifest-declared versions**, not schemas actually downloaded or
validated here. The repository tree exposes release READMEs, not the corpus.

Access checks followed PIDSMaker's [E3 data folder](https://drive.google.com/drive/folders/1fOCY3ERsEmXmvDekG-LUUSjfWs6TRdp-)
and [E5 data folder](https://drive.google.com/drive/folders/1GVlHQwjJte3yz0n1a1y4H4TfSe8cu6WJ).
The browsing client returned a Drive shell without file listing/sample bytes. The
official E3 [release root](https://drive.google.com/drive/folders/1QlbUFWAGq3Hpl8wVdzOdIoZLFxkII4EK)
returned a browser safety/open error. Actual corpus access therefore remains
**UNKNOWN/AUDIT_INCOMPLETE**, not denied, private or missing. No archive downloaded.

| Candidate | Inspected identity/time evidence | Outcome/reference gap and role |
|---|---|---|
| THEIA E3 / TRACE E3 (Linux leads) | Release manifests plus E3 importer CDM18 UUID/time expectations; no raw bytes | Need actual exec/open/connect record semantics, lifetime and return fields, missing/failed records and independent operation receipts. Primary role unresolved; potential external stress check. |
| CADETS E3 (FreeBSD lead) | Same importer exposes UUID/time and provider command representation difference | Could adapt source-specific open/connect/exec and errno semantics without pretending it is Linux Tracee. Raw result preservation and reference mapping unverified. External stress candidate. |
| E5 corresponding Linux streams | Official manifest identifies CDM20 and separate reference report | No CDM20 schema or telemetry inspected; do not import CDM18 assumptions. Outcome coverage/reference granularity unknown; role unresolved. |

The release describes TA1 telemetry collection and separately produced TA5.1 action
reports: **INDEPENDENT_IN_COLLECTION at report-channel level**, adjudication of these
selected operation claims UNKNOWN. That separation does not establish per-operation
truth or independent human review. At selected-claim level, combined independence
remains **UNKNOWN** until a reference pair is inspected. Attack reports, indicators
and stream annotations may locate relevant behavior without certifying the outcome
of every syscall. Failed, incomplete, conflicting and same-template matched-outcome
coverage is UNKNOWN for all these raw candidates. Group by engagement/host/workload
and preserve provider-specific missingness; avoid selecting only published favorable
scenarios. No provider is rejected simply because it is not Tracee.

## Bound and conclusion

This audit stopped at primary-source metadata, two repository trees, minimal source
files and release/ground-truth documentation. It did not expand to another corpus:
none of the inspected primary leads established an additional operation-reference
source worth opening within this bound. Public snippet mirrors were not accepted
as substitutes for an author/provider release and its schema.

Existing fixtures suffice for implementation logic, not the selected scientific
pilot. Public data may contain usable outcomes, but access, original semantics,
independent reference granularity and meaningful matched groups are unverified.
No evidence-based conclusion yet requires a new live session. If a follow-up audit
cannot supply those facts, the smallest prospective benign alternative is one
isolated process scope with direct image execution plus failed attempt, openat
returns including explicit failure, and owned local connect returns including
in-progress status, with a separately collected process-lifetime/exec-transition
reference and per-invocation return/errno receipts. Collection independence would
still not imply human adjudication. This conditional scope is not an execution
recipe, VM/collector setup, service startup or authorization to collect.
