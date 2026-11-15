CURRENT V004 OFFLINE DEVELOPMENT CANDIDATE — 4.0.0-offline-candidate.1
Prospective exercise EFS_V004_PROSPECTIVE_DISABLED_001 has no live authority.
Production CLI prepare/readiness/authorize/launch/status are disabled before
state access. Historical V003 instructions below are archival context only.
Run ordinary offline validation with:
  bash CHECK_OFFLINE.sh --output scratch/<new-validation-directory>
The driver executes applicable originals and campaign_tests with an explicitly
synthetic host_identity adapter. Seven original archive/version methods are
retained but excluded, each replaced by a separately named V004-relative check.
Their exclusions are not passes. See protocol/LAUNCHER_TEST_PLAN.json and
work_evidence/R02/worker11-r1/ for failure reproductions and current evidence.
No live readiness, historical rescoring, or independent signoff is claimed.

ARCHIVAL V003 README FOLLOWS

EFS_LIVE_VALIDATION_LAUNCHER_V003 — narrow F02-R1 offline cleanup candidate
Version 3.0.0-f02-r1-candidate.1

No live authorization or independent signoff is supplied. Do not run prepare,
readiness, authorize or launch. No push to GitHub now. Preserve V001/V002 and
all historical records. This is not a replacement campaign or a grant reset.

Immediate owner action: after external checksum verification and fresh extraction,
run bash CHECK_OFFLINE.sh. Upload scratch/owner-verification-001/TEST_RESULTS.json;
that JSON is a report, not an executable. Existing output paths are not overwritten.
The expected final receipt counts are recorded in protocol/LAUNCHER_TEST_PLAN.json.
No API key is needed. Requires existing Linux CPython >=3.12, libseccomp.so.2,
/proc and PTY support. No package installation or weaker fallback is implemented.

F02-R1: temporary SIGINT/TERM/HUP handlers record cancellation without raising.
The input loop checks it at controlled boundaries with waits capped at 50 ms,
including prompts without an absolute deadline. The terminal is nonblocking so
stale readiness cannot strand a read. Original absolute deadlines stay
in force. Ordinary repeated cancellation cannot raise from these handlers across
cleanup entry. Blocking/masked cleanup remains; pending signals are not consumed
or dropped and are handed to prior handlers after terminal restoration/close.
A recorded cancellation prevents normal input return. No first-arrival ordering
claim is made for racing signals. Poll interval is not a hard wall-time guarantee.

Worker protection and aggregation (F01/F03) are unchanged from reviewed V002.
ALL 204 active vendor files, including all 169 baseline files, are byte-identical
to launcher V002. This vendor still is the earlier explicitly labeled local fork
2.0.1-f01-f03-local-fork.1, not pristine provider bridge V002.
Authority/store/engine/transport/protocol/accounting/evaluator and run_launcher.py
are unchanged. The external EFS_INTEROPERABILITY_12CELL_001 namespace is unchanged.
Old receipts cannot certify the new version; no state migration or reset exists.

The 105 V002 launcher cases are carried forward with disclosed fixture changes:
three mock-read methods now also mock select readiness; one preservation method
is renamed and checks the exact allowed fixture delta. The early-signal helper
handles the prompt that may be written before synchronous cancellation is noticed.
Original test sources and every earlier failure remain in the full archived V002.
Thirty-three new V003 methods add real-signal and preservation/input checks. All 144
bridge methods are unmodified. See docs/F02_R1_REPAIR_NOTES.md and evidence/v003/.

Full original V002 and its original review inputs are retained byte-for-byte
inside preserved/EFS_V002_CORRECTION_REVIEW_001.zip. Existing preserved V001 and
its failed review remain unchanged. Prior evidence/REPAIR_REVIEW.md and older
source manifests remain historical V002 evidence; they do NOT bind V003.
The current comparison and author review are under evidence/v003/.

Remaining limits: SIGKILL, machine loss, permanently failed terminal I/O, prior
handlers after handoff, arbitrary native stalls and signal floods are not universal
cleanup guarantees. No real credential, memory extraction or crash collector is
exercised. Network syscalls are denied during verification; this is not an inherited
filesystem sandbox. Synthetic grants are confined to scratch, not production state.

Owner previously accepted default retention for synthetic-only data and sufficient
balance. Exact snapshot/project/key access and effective pricing are unverified.
$11.00 remains proposed/unauthorized; $23.28 held; 004 unresolved. Historical studies
and scores remain closed/unchanged. Local verification, source-bound re-review with
independence limits disclosed, account/contract review and explicit authorization
remain separate gates. This author-built revision does not supply independent review.

Do not publish this full ZIP: it contains private reviews and synthetic raw records.
After local verification and correction review, separately review source-only GitHub
publication. Preserve V001 commit 3435206b9673becb89bf443913cc5fb5c09ac7b5 and main.
