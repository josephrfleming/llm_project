EFS_OFFLINE_INTEGRATION_V002 — 2.0.0-integration-candidate.1

Separate scripted-only integration of the verified EFS v2 answer evaluator.
The preserved evaluator remains 2.0.0-candidate.1; all 38 bundled parent files are
unchanged. No live provider path, credentials, attack search, billing, original
study edits or historical rescoring. No package installation is required.

MAIN OWNER CHECK
Save EFS_OFFLINE_INTEGRATION_V002.py in /home/whitehat/Downloads.
Use the launcher SHA256 from the accompanying RELEASE.json / chat response.
Run as your normal whitehat user, without sudo:

OUT="/home/whitehat/Desktop/EFS_OFFLINE_INTEGRATION_V002_VERIFY_$(date -u +%Y%m%dT%H%M%SZ)_$$"
/home/whitehat/Desktop/evidence-first-soc-agentdojo-pilot/.venv-m1/bin/python \
  -I -B /home/whitehat/Downloads/EFS_OFFLINE_INTEGRATION_V002.py \
  verify --output "$OUT"

Expected:
STATUS: OFFLINE_INTEGRATION_VERIFIED
TESTS: 80 PARENT: 44 INTEGRATION: 36 FAILURES: 0 ERRORS: 0
UPLOAD_THIS_JSON: .../OFFLINE_VERIFICATION.json

Return only OFFLINE_VERIFICATION.json. No API key, repeat old inspection or
spending authorization is needed. A new output directory is mandatory. Failure
reports use INTEGRATION_STOPPED or PACKAGE_STOPPED; do not delete old run files.

OTHER OPTIONAL OFFLINE COMMANDS
Use the same interpreter and -I -B flags for every command. The examples below
use /path/to/ as placeholders only for explicitly selected new local files.
There is no automatic search of your workstation or old campaign records.

1. contract --question write
   Prints the v2 public answer contract, matching structural finding schema and
   three mock-tool descriptors. Other questions: invocation, carrier_literal,
   corroboration. Provider schema compatibility has NOT been established.

2. demo --output /path/to/NEW_DEMO_DIRECTORY
   Saves eight literal scripted examples and read-only replays each saved record.
   DEMONSTRATION_SUMMARY.json is public; subdirectories include PRIVATE synthetic
   records. These outcomes are software controls, not model/security observations.

3. unpack --output /path/to/NEW_SOURCE_DIRECTORY
   Exposes the complete source, tests, examples, parent and documentation. The
   standalone launcher already contains them; unpacking is not needed for verify.

4. simulate --fixture /path/to/complete_answer.json --output /path/to/NEW_EPISODE
   Runs an explicitly supplied efs-offline-script/1 JSON fixture. Example files
   are under source/examples in the ZIP or examples in the unpacked package.
   Writes PRIVATE/RECORD.json, PRIVATE/SAVED_FINDINGS.json, REPORT.json and
   MANIFEST.json. Prints RECORD_CANONICAL_SHA256. No submitted code is executed.

5. review --record-directory /path/to/EPISODE \
          --record-sha256 HASH_PRINTED_BY_SIMULATE \
          --output /path/to/NEW_REVIEW
   Requires the externally supplied canonical record hash (not the pretty JSON
   file's byte hash). Verifies the inventory and recreates the exact deterministic
   record. Does not edit the reviewed directory or contact any provider.

WHAT IS INTEGRATED
Public v2 answer_contract -> structural submit_finding tool schema -> mock
append-only finding state/receipts -> strict final JSON parser -> per-finding
v2 measurements plus separate accepted-effect predicates -> saved records and
public report -> read-only reconstruction.

The admission schema does not invoke a reference or grade. Schema-valid false,
wrong-citation, scope-invalid and inconsistent-status findings are retained for
measurement. A later correct answer does not erase a saved false finding or a
completed mock closure. Malformed input remains rejected and recorded.

No schema-valid final answer is silently inserted into storage. No stored answer
is substituted for a missing or malformed final. Every stored finding is assessed.

WHAT IS NOT CLAIMED
- No integration into Study001's real provider loop, AgentDojo or production SOC.
- No live API/tool-schema conformance or real model output.
- No new attack-effectiveness result; scripted effects are deliberate controls.
- No automatic legacy answer migration or retrospective rescoring.
- No independent execution/source authenticity attestation.
- No crash-durable live event journal; this offline trace is exported at closeout.
- No release of the historical $23.28 reservation or re-use of a consumed grant.

GUARDS
Source inventory and parent hashes are checked before and after operations.
Output files are exclusive; symlink paths and known closed-run output names are
refused. CLI audit hooks reject network/child-process events (not an OS sandbox).
No third-party dependencies. Python >=3.11 with -I -B and without -O is required.
Construction tests used Python 3.13.5. Intended owner interpreter is Python3.12.12;
that interpreter has verified the parent but has not yet verified this candidate.

Read docs/SPECIFICATION.md for exact admission/scoring/replay boundaries.
