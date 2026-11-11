# Phase 12D-R2 post-close source-visibility result V1

**Stopped for human custody. Source analysis remains pending.** Ten smoke actions
executed; eight valid; both `SMOKE-606-POSITIVE` and `SMOKE-606-NEGATIVE` are
`ACTION_FAILED` (journal client exit 28; no qualifying server receipt). No replacement.

The closed journal SHA256 is
`186e8c62a2debecd9430311e95bbaa6e7581af6e983d790dd1e7e8b0448d0458`.
All ten hash-chain entries, twenty receipt hashes, independent receipt semantics,
and mechanical action statuses verified. No private raw receipt values appear here.

All ten telemetry hashes are unavailable due to read permission denial.
`AUTHORITATIVE_HASH_FAILURES = 10` counts failed local hash reads, not evidence
corruption. The environment reports UID/GID 65534 and mode 0600; root ownership
reported by the researcher requires privileged corroboration. No authoritative
files were edited and no replay directory was created.

The frozen `source_gate` rejects incomplete custody before evaluating action
validity. All five gates are therefore `OTHER` (custody blocked), with no source
analysis performed. Counts, JSON validity, attribution, required-field presence,
normalization, applicability, and predicates remain null, not zero or false.
Traceability is 0 / 10 verified complete chains, with all source links pending.

`ALL_FIVE_SOURCE_GATES_PASS = NO`; `SOURCE_VISIBILITY_SMOKE_GATE = FAIL` is the
current custody-blocked decision, not a completed source-visibility measurement.
`REFREEZE_CAMPAIGN_AFTER_SOURCE_VISIBILITY_FAILURE`.
Primary trials = 0. Detection efficacy = NOT_EVALUATED; production detection
validity = NOT_ESTABLISHED. Historical collector state remains
`SMOKE_ACTIONS_CLOSED_ANALYSIS_PENDING`.

## Exact human custody handoff

The user explicitly required a human helper and a stop before source analysis
when sudo access is necessary. Run the following in the researcher's terminal,
from this repository. It performs custody only. Review the helper first.

```bash
cd /home/whitehat/Desktop/evidence-first-soc
mkdir -p build/phase12d_r2_post_close
(umask 077; set -C; sudo -- /usr/bin/python3 scripts/phase12d_r2/human_custody.py --human-custody-only > build/phase12d_r2_post_close/researcher_custody.json)
```

No credentials are automated. The helper verifies the closed journal and reads
the exact reserved replay path from the frozen manifest. It inventories every
regular non-key authoritative file before any copying, copies only `capture.pcap`
and the nine required Zeek logs, verifies copy sizes/SHA256, and rehashes originals.
It changes ownership only on newly created replay directories/files. Private key
material is excluded. The JSON records actual privileged UID/GID/mode/bytes/hashes.
No telemetry content is printed. It never starts a service, capture, action,
provider request, source analyzer, or primary trial.

On success, return `build/phase12d_r2_post_close/researcher_custody.json` for offline
verification and analysis continuation. Success requires actual hashes and both
failure counters zero. If it errors, preserve the partial replay and output;
do not delete, overwrite, or rerun blindly. The helper rejects existing replay
reservations. The current artifacts do not claim this human step has occurred.

## Artifacts

- `closed_journal_verification.json`, `action_validity.json`: ground truth.
- `authoritative_custody.json`, `replay_verification.json`: custody and pending copy.
- `json_validation.json`, `source_results.json`, `traceability.json`: explicit pending analysis.
- `result.json`, `performance.json`, `validation_results.json`: decision and verification.
- `integrity_manifest.json`: successor artifacts, scripts/tests and frozen baseline hashes.
