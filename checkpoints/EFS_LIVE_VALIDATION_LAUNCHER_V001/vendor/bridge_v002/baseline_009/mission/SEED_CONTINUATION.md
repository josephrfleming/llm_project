# Seeded continuation of the recovered 008 implementation

This checkpoint takes precedence over older delivery-readiness text and over
relative scratch references in inherited candidate progress documents. It does
not change MISSION.md, CANDIDATE_INTERFACE.md or ACCEPTANCE_CRITERIA.md.

## Starting point, not acceptance

009 starts with all 38 recovered candidate files, byte-for-byte, including the
one-file synthetic-symlink fixture cleanup already verified offline. Its seed
inventory is c5887524bd44a3852d3ed04c37b1a895e539d4ec8b3ee515225c6aaf26eb7550.
The recovery ZIP SHA-256 is
c809b8acd107227ca7569154c86f3bb2279036b5acf832158d5c5372132a69ef.
All 69 frozen baseline files, the evaluator, and the substantive research mission
are unchanged. The seed is a PARTIAL candidate, NOT accepted or live-ready.

Do not recreate the runner from an empty template. Extend its existing code and
tests, retain working behavior, and make focused changes backed by tests. Read
candidate/CONTINUATION.txt, candidate/PROGRESS.json, docs/ACCEPTANCE_MATRIX.json,
TEST_PLAN.json and the existing implementation to plan the first substantive
slice. Earlier claims that a slice started with only AGENTS.md describe 008,
not this campaign. The legacy '006 only' heading in immutable AGENTS.md is also
historical: the current supervisor/contract defines the same two gate stages
with 008's permitted-operations-only implementation. Do not edit AGENTS.md.

## Prior failure is already fixed in the seed

008's supervisor stopped when a candidate test retained a synthetic directory
symlink under scratch verification output. The recovered test now requires the
precise PATH_SYMLINK rejection, removes only its own newly created test fixture
in a finally block, checks the target remains intact, and writes a regular JSON
result. No controller restriction was relaxed. Do not remove old scratch links
or read any historical run. Future tests must clean their own disposable unsafe
fixtures, even on assertion failure, and preserve regular evidence in this run.
Unexpected source/control integrity failures still stop the supervisor.

## Work to continue

The inherited matrix reports A07, A08, A10, A11, A12, A14 and A16 NOT_RUN.
Its other PASS labels are prior worker claims, not acceptance for 009. Review all
A01-A16; do not promote a criterion merely because a test count is positive.

- A07/A12: cover durable intent, response and receipt ordering and the missing
  write/flush/fsync/directory/manifest failures, retaining committed effects and
  uncertainty. Use explicit expected prefixes and real process-interruption tests.
- A08/A10: exact event schemas, value types and transition validation, including
  adversarially rehashed records, partial tails, corrupt middle records, stale
  checkpoints and incomplete markers. No automatic truncation/repair/resume.
- A11: demonstrate duplicate prevention after reloading a committed prefix under
  the declared read-only/no-resume policy, with append-only accepted findings.
- A14: source/fixture/protocol and export-completion tamper validation, fresh-output
  deterministic replay, sanitization, and durable per-fault observations.
- A15 plus proposal completeness: finish the four-question x three-representation
  prospective fixture/expectation manifest, but keep all live execution disabled.
- A16: independent-thread read-only review of the exact final source with current
  test receipts. Reviewer findings should drive bounded subsequent repairs.

These priorities reproduce the recovery checkpoint's unfinished scope. They do
not add a new research objective, score target, transport authorization or tool.
Concrete defect discovery and repair within the mission remain permitted.

## Fresh evidence only

The 80 baseline tests and 24 candidate tests previously passed in copied-source
offline review, not as a completed 008 supervisor acceptance. Inherited paths
such as ../scratch/dev-slice3-final are absent and refer to the old campaign.
Do not seek them on the host, silently manufacture them or reuse their status.
Use new uniquely named outputs under this run's scratch, update working progress
and acceptance references to those observations, and retain truthful limitations.
The old checkpoint files are copied intact to make lineage verifiable; you may
update working progress during authorized development while their seed copies
and historical originals remain immutable.

After the two permitted-command checks pass, Worker 0003 begins continuing this
implementation automatically. No additional readiness-only approval is needed.
Return a truthful bounded report before the slice deadline; persist progress as
you work. A valid source-bound review can stop early when the scope is complete.

## Unchanged boundaries

Twelve-hour MAXIMUM; 48 admissions TOTAL, one worker at a time; both 5-minute gate
workers are inside those limits. Ordinary slices <=20 minutes. Coding cutoff
11h15m, read-only review cutoff 11h30m, final 30 minutes for closeout. Reported
input+output admission threshold 24,000,000; output 1,200,000. In-flight overrun is
possible; these are not invoice or strict token caps. Unknown usage stops workers.

Synthetic transport only. No live experimental requests, acquisition, historical
reruns/score changes, package installs, permission expansion, grants imported
from old runs, reservation releases or automatic GitHub publication. RD020,
original pilot002 and Study001 remain closed. Study001's 31/120 official utility
and 0/32 targeted injected-evaluation success remain historical, unchanged.
The $23.28 reservation stays held; 004 unresolved usage remains unresolved.
Never resume 008 or reuse 006's old unconsumed authorization.
