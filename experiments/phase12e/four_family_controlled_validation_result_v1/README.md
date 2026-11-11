# Phase 12E — final results record V1

## Assessment and provenance

**PASS under the frozen engineering criteria.** This derivative closes the completed
four-family campaign. It neither authorizes nor prepares another campaign. The
assessment is read from saved `result.json`, not inferred from shell exit status.

Repository branch: `phase12e/four-family-controlled-validation`.
Preparation and pre-report HEAD: `81e6517f311bf4fd79ac6af8c07a5230d43b026f`.
Initial working tree: clean. Only this derivative directory is committed by this task.
The resulting commit identity is available from Git history; it cannot be embedded
in its own contents.

Campaign: `phase12e-four-family-controlled-validation-v1`.
Protocol hash: `c9a8306f10f6d4b5dab191a537d485bc21e5a9217f8eef214eae4cc9f3790f55`.
Analysis directory, relative to repository root:
`build/phase12e/phase12e-four-family-controlled-validation-v1-primary-001/analysis-v1/`.
The frozen manifest defines that session build directory as `runtime_relative_path`;
`analyze.py` appends `analysis-v1` (there is no extra literal `runtime/` directory).

Sources and before/after SHA-256 values are listed in [evidence_manifest.json](evidence_manifest.json).
Machine-readable safe aggregates are in [result_summary.json](result_summary.json).
Interpretation follows the unchanged
[frozen analysis plan](../four_family_controlled_validation_v1/analysis_plan.md).

## Original endpoint and replacements

| Original measure | Result |
|---|---:|
| Planned | 40/40 |
| Collector-executed | 40/40 |
| Sealed | 40 |
| Mechanically valid | 40 |
| Source-attributable | 40 |
| Evaluable | 40 |
| Concordant | 40 |
| Concordant / evaluable | 40/40 (100%) |
| Complete original-trial chains | 40/40 |
| Concordant complete original-trial chains | 40/40 |

Zero excluded, unsealed, unevaluable or discordant originals. No failure trial IDs
or earliest failure stages apply. All matching primary observations were retained;
no favorable observation was selected for this report.

Replacements: 0 executed, sealed, mechanically valid, attributable, evaluable,
concordant or complete; ceiling 40. Replacement concordance is undefined (0/0).
Live replacement handling was not exercised. Combined: 40 evaluable, 40 concordant;
this does not change the original denominator of 40.

| Rule / family | Positive evaluable / planned | Expected MATCH | Negative evaluable / planned | Expected NO_MATCH | Discordant / unevaluable |
|---|---:|---:|---:|---:|---:|
| 601 TCP | 5/5 | 5 | 5/5 | 5 | 0 |
| 602 DNS | 5/5 | 5 | 5/5 | 5 | 0 |
| 603 HTTP | 5/5 | 5 | 5/5 | 5 | 0 |
| 604 TLS | 5/5 | 5 | 5/5 | 5 | 0 |

These are trial counts. Every attributed primary predicate must be MATCH for a
positive or NO_MATCH for a near-negative under the frozen endpoint.

## Routing: recorded decisions and interpretation

| Population | INVESTIGATE | IGNORE | INSUFFICIENT_EVIDENCE | RETAIN |
|---|---:|---:|---:|---:|
| All routed observations | 15 | 25 | 41 | 0 |
| Trial-associated observations | 15 | 15 | 10 | 0 |
| Matched-positive trial observations | 15 | 0 | 5 | 0 |
| Near-negative trial observations | 0 | 15 | 5 | 0 |

There are 82 normalized records, 81 routed observations, 81 final cases and 81 case
memberships in each partition. One `packet_filter.log` record is not routed.
42 normalized observations are unmatched to primary-trial attribution.

**Confirmed from saved decision traces:** all ten TCP trial observations are
`PARTIAL` and route to `INSUFFICIENT_EVIDENCE`. Their exact uncertainty entries are
`UNMAPPED_FIELDS_RETAINED` and `partial native observation`. Five TCP positives have
MATCH, rule signal 5 and priority 5; five TCP near-negatives have NO_MATCH, rule
signal 0 and priority 0. The other signal components are zero. Safe trial-level
reason summaries are included in `result_summary.json`. Across the full routed
population, both uncertainty entries occur on the same 41 observations.

**Interpreted from implementation:** the native source layer records retained
unmapped fields as a diagnostic and classifies those observations PARTIAL. The
bounded router adds `partial native observation`; native routing carries these
uncertainties forward. In `src/evidence_first_soc/zeek_detection/executor.py`, any
nonempty uncertainty list selects INSUFFICIENT_EVIDENCE before testing the priority
threshold. `src/evidence_first_soc/routing/models.py` supplies rule weight 5 and
INVESTIGATE threshold 5. Thus the positive TCP rule signal reaches the numeric
threshold, but uncertainty has precedence. No threshold, mapping, quality policy,
rule or pipeline was changed.

**Not recorded:** a separate per-trial policy-branch narrative or threshold field
in the decision payload. The precedence explanation above is based on the existing
implementation, while states, priorities, components and reasons are saved facts.
No independent human operational adjudication was performed in this task.

Predicate concordance establishes agreement with the frozen research-test condition.
Operational routing also considers evidence quality. An insufficient matched TCP
observation is not, by itself, evidence of a routing bug. The frozen analysis plan
requires no minimum INVESTIGATE count; routing and cases do not imply containment.

## Partition coverage

All four databases have `stage=COMPLETE` and final checkpoints agreeing with the
saved partition-equivalence report. All 14 canonical components agree: anchors,
applicability, attempts, case_final, case_revision, edges, global_counts, inventory,
membership, native_results, nodes, pre_native_routing, routing and source.

| Configuration | Physical records | Position range | Distinct chunks | Chunk IDs |
|---|---:|---|---:|---|
| natural/100 | 82 | 0–81 | 1 | 0 |
| natural/250 | 82 | 0–81 | 1 | 0 |
| reverse/500 | 82 | 0–81 | 1 | 0 |
| interleaved/1000 | 82 | 0–81 | 1 | 0 |

Read-only inspection of physical ordering confirms the two natural orders agree,
reverse is the exact reverse, and interleaved is distinct. Input-order equivalence
and configuration equivalence were tested. **No processing chunk boundary was
crossed in any run.** The implementation flushes a residual batch when input ends;
82 is below every configured chunk size. This campaign does not exercise multiple
chunks or actual chunk-boundary variation.

Separately, the historical Phase 11F
[README](../../phase11f/zeek_native_detection_contracts_v1/README.md) and
[partition report](../../phase11f/zeek_native_detection_contracts_v1/partition_invariance_results.json)
record 12,306 observations across chunk sizes 100/250/500/1000 and matching semantic
outputs. That earlier large-history validation is historical evidence, not a
measurement from this campaign, and was not rerun here. No regression tests were
run or newly claimed by this documentation task.

## Custody and traceability

The human helper recorded matching authoritative before/after inventories of 143
entries, zero authoritative hash failures and zero replay-copy hash mismatches.
Eight replay files were copied; private keys were excluded. The helper recorded
that it did not execute source analysis.

The completed offline analysis independently checked replay sizes and hashes against
the authoritative inventory and rehashed accessible authoritative non-telemetry
files. Root-only authoritative telemetry relied on the human verification; this
task performed no duplicate privileged reads or custody rerun.

Before source joining, analysis verified the action journal seal and chain, exact
commands, schedule, condition/port identity, receipt hashes, mechanical receipts,
clock agreement and labels. Its ground-truth artifact records 40 sealed entries,
40 original executions, zero replacements and zero unsealed executions. Executor
integrity finalization also verified its internal case journal and references.

All 40 originals have complete recorded links through journal/receipts, raw bytes,
authoritative/replay file hashes, normalized observations, applicability, predicates,
routing and case membership. The result has 40 trace links with no missing link
fields. Seven copied logs contain 82 valid strict JSON objects and zero malformed
lines; binary PCAP is excluded from JSON validation. `quic.log` and `weird.log` are
explicitly absent; all four required primary source paths are available.

## Performance and preservation

Total analysis elapsed time: **NOT_RECORDED**. Reported peak RSS: **150.0703 MiB**;
largest saved sampled stage RSS: **150.5078 MiB**. No resource-limit failure was
recorded under the shared 2048 MiB / 1200-second bounds. Repeated stage names overwrite
earlier partitions' measurements. The saved stage sum (approximately 0.1694704 s)
is not total four-partition runtime. Sampling may miss brief peaks; stage peaks
are non-additive and capture duration is excluded. See [limitations.md](limitations.md).

Before/after file hashes cover the entire frozen Phase 12E preparation directory,
all nine analysis artifacts, the custody record as one opaque file hash (not its
private inventory), collection state, and the implementation/historical references
used here. No raw evidence, runtime databases, receipts, private source values,
keys or complete custody inventory are copied into this report. Hash equality
checks preservation of those referenced files, not a new custody certification
of every original evidence byte. Local originals remain in place. A tracked report
does not back up ignored runtime evidence; no upload or external transfer occurred.

Task counters: NEW_CAPTURE_SESSIONS=0; NEW_TRIAL_ACTIONS=0; ANALYSIS_RERUNS=0;
EXPERIMENTAL_PROVIDER_CALLS=0; ATTACK_EXECUTION=0; CONTAINMENT_ACTIONS=0.

This result establishes the frozen engineering endpoint for this one controlled
four-family local campaign. Detection efficacy remains NOT_EVALUATED and production
detection validity remains NOT_ESTABLISHED. The original five-family smoke FAIL
is preserved; selection of these four families was informed by prior smoke.
