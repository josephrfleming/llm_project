# Phase 12D-R2 final post-close source-visibility result V1

**SOURCE_VISIBILITY_SMOKE_GATE = FAIL.** Rules 601–604 pass source visibility;
Rule 606 is `FAIL_ACTION_INVALID`. The frozen all-five requirement remains intact.
Next direction: `REFREEZE_CAMPAIGN_AFTER_SOURCE_VISIBILITY_FAILURE`.
No primary campaign is authorized or executed.

## Custody and historical assessment

The completed human-only custody result verified 54 non-key authoritative files,
including ten telemetry files. Its before/after inventories are identical. Both
failure counters are zero. This analysis independently rehashed all ten readable
replay copies and verified their byte counts, SHA256 hashes, and mode 0600. It also
rehashed the 44 readable non-telemetry authoritative files. It did not rehash the
root-only telemetry, rerun the custody helper, or recreate the replay reservation.
The human inventory reports root ownership and mode 0600 for authoritative telemetry.
The private key remains excluded. The reported second shell invocation's noclobber
refusal does not supersede the successful custody result.

`historical_custody_blocked/` preserves the prior assessment byte for byte, including
its then-pending fields and handoff instructions. Those instructions are historical,
not a request to repeat custody. `starting_state.json` records the adopted untracked
files' original hashes and the committed baseline. These files were not part of
starting HEAD `a1db384ab298a3a84367ea42a0409f17b3e5e872`. The helper is unchanged.
The collector's pending status is preserved as a historical snapshot in `result.json`;
the final assessment explicitly supersedes it.

## Results

Ten closed smoke actions: eight mechanically valid, two invalid, zero replacements.
The hash-verified journal and twenty receipt hashes establish action ground truth.
The journal SHA256 remains
`186e8c62a2debecd9430311e95bbaa6e7581af6e983d790dd1e7e8b0448d0458`.

For Rules 601–604, positive action status is `POSITIVE_CONDITION_PERFORMED` and
negative status is `NEGATIVE_TWIN_PERFORMED`. Both Rule-606 actions are `ACTION_FAILED`.

| Rule | Positive / negative observations | Required source fields | Source gate | Positive / negative predicate |
|---|---|---|---|---|
| 601 | 1 / 1 | `proto`, `id.resp_p`: present | PASS | MATCH / NO_MATCH |
| 602 | 1 / 1 | `qtype_name`, `query`: present; TXT | PASS | MATCH / NO_MATCH |
| 603 | 1 / 1 | `method`, `uri`: present; POST | PASS | MATCH / NO_MATCH |
| 604 | 1 / 1 | `established`, `server_name`: present; established true | PASS | MATCH / NO_MATCH |
| 606 | 1 / 1, descriptive only | `server_name`: present | FAIL_ACTION_INVALID | Not evaluated / not evaluated |

Attribution uses only `campaign_execution.audit.attribute`, frozen action windows,
source ports, loopback endpoints, capture identity, and source family. Every matching
primary-family observation is retained. There is no cross-action attribution ambiguity.
No query, URI, SNI, destination-port predicate, or detector result selects observations.
Existing native mappings and applicability/rule evaluation are unchanged. Source
presence, mechanical status, and predicate results are recorded independently.
A present false value remains present; the false TLS establishment observations here
belong to the failed QUIC actions, not the valid Rule-604 pair.

JSON validation: conn 10, dns 2, files 2, http 2, packet_filter 1, quic 2, ssl 4,
weird 2, x509 1. All 26 records are valid JSON objects; zero malformed records.
The pcap is excluded from JSON validation. Blank, malformed, non-object, duplicate-key,
and nonfinite-number records are counted and reported as malformed rather than skipped.

Traceability: **8 / 10 executed actions**, **8 / 8 mechanically valid actions**,
and **8 / 8 attributable and source-evaluable valid actions** have complete chains.
Each chain records the journal/receipt hashes, raw byte locator/hash, human-verified
authoritative whole-file hash, normalized observation hash, applicability, and predicate.
Raw bytes are retrieved and rebound through the existing normalizer. Source values
remain local; the committed chain uses hashes and field names. Neither invalid action
counts as a complete evaluation chain.

## Rule-606 failure localization

The frozen commands use curl with `--http3-only` and a three-second connection timeout.
Both closed client receipts report exit 28 and a connection timeout after 3000 ms:
`CLIENT_TIMEOUT`. Positive and negative conn records respectively report two and three
originator UDP packets, zero responder packets/bytes, and state S0. Each has one QUIC
record with SNI and one TLS record with SNI and `established=false`. Both qualifying
server receipts are empty. Nginx diagnostics contain only startup/shutdown notices;
stdout is empty. This supports a client connection timeout with no observed responder
traffic or qualifying application receipt. It does not identify the internal reason
for the missing response or a particular QUIC/TLS handshake failure.

Incidental QUIC/SNI visibility cannot repair the failed action labels or satisfy the
frozen all-five gate. No service was started and no action was retried for diagnosis.

## Scope and verification

The only conclusions concern valid smoke source visibility, prospective predicate
behavior, and traceability. `DETECTION_EFFICACY = NOT_EVALUATED` and
`PRODUCTION_DETECTION_VALIDITY = NOT_ESTABLISHED`. One pair per family supports no
production false-positive rate, ATT&CK effectiveness, or detection-efficacy claim.

All of these remain zero: new capture sessions, new smoke actions, primary trials,
experimental provider calls, attack execution, and containment actions.

`performance.json` measures this offline process and its analysis stages; capture
duration is excluded. `validation_results.json` records regressions and preservation
checks. `integrity_manifest.json` binds final derivative artifacts, the historical
assessment, scripts, and tests, excluding itself. The frozen tracked baseline is
bound separately by `starting_state.json`.

The reviewed offline completion entry point is
`scripts/phase12d_r2/prepare_post_close.py --finalize-offline`. It reads existing evidence
and writes derivative analysis only; it neither invokes nor modifies the custody helper.
Raw telemetry, receipts, the private key, and `researcher_custody.json` remain local
and ignored. This result is a single local commit with no push or tag.
