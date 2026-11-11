# Scope, limitations and instrumentation notes

## Scientific and operational scope

- One local campaign, with repeated fixed action recipes: five positives and five
  near-negatives per selected family. Repetition is not independent diversity of
  environments, recipes or threats.
- Four-family selection was informed by prior development smoke. The original
  five-family smoke remains FAIL, as documented by the frozen preparation README;
  this result neither repairs nor supersedes that historical failure.
- 605's ineligible source condition and 606's unresolved mechanical failure remain
  outside the primary result. Neither their detections nor live replacement
  execution were validated by this campaign.
- Predicates are RESEARCH_TEST_RULES, not production detections. No general IDS
  accuracy, false-positive-rate estimate, precision/recall/F1, or efficacy claim
  follows from 40/40 conditional concordance. Production validity is not established.
- No independent human adjudication was performed by this documentation task.
- Routing uncertainty and predicate outcomes are distinct. All ten TCP trial
  observations retain recorded partial-quality uncertainty, including five MATCH
  observations at priority 5. No routing repair or new pass criterion is warranted
  solely by that state; the existing uncertainty precedence explains it.
- Input-order and configuration equivalence were demonstrated, but all 82 records
  occupy chunk 0 in every partition. No chunk-boundary behavior was exercised here.
  Historical Phase 11F large-history results are separately attributed in README.

## Performance record limitations

- Total analysis elapsed time = NOT_RECORDED.
- Repeated stage names overwrite earlier partition measurements because
  `Budget.measure` assigns `measurements[stage]` on every occurrence.
- The saved stage sum is not total four-partition runtime. Do not reconstruct total
  runtime from stage sums or filesystem timestamps.
- Reported peak RSS = 150.0703 MiB; largest saved sampled stage RSS = 150.5078 MiB.
  These are distinct reported measures, retained as saved without reconciling them
  into a fabricated single measurement.
- Sampling may miss brief peaks. Stage peak values are non-additive; capture duration
  is excluded. No resource-limit failure was recorded (2048 MiB / 1200-second shared
  budget); analysis performed its final shared-budget check before publishing PASS.

## Future instrumentation corrections — not implemented

These are documentation notes only, not another campaign plan or authorization.

- Persist one monotonic total elapsed time for the entire offline analysis, including
  custody verification, all partitions, attribution and final publication work.
- Key stage measurements by partition and invocation, or append them, so repeated
  names preserve every measurement rather than overwrite prior values.
- Save observed batch counts, chunk ranges and boundary crossings alongside the
  configured sizes, making physical coverage explicit in the summary.
- Preserve separate process high-water and sampled RSS measures with their units,
  source and sampling cadence; document possible sampling gaps.
- Persist explicit final resource-check status and limit-failure stage without
  changing existing limits or resetting budgets per partition.

## Preservation and privacy

The evidence manifest hashes local existing artifacts without publishing their
private contents. No root-only telemetry was reread. This task rechecked saved
results and preservation hashes, not original receipts or the custody procedure.
The before/after scope is the manifest's files; unlisted raw evidence is not claimed
as independently reverified. Nothing was uploaded, and local ignored runtime
originals remain necessary: this tracked derivative is not their backup.

Only report JSON parsing, reference/hash checks, aggregate consistency, privacy
inspection and Git diff/whitespace validation were performed for this task. No
campaign, analyzer, custody helper, tests or experimental provider was executed.
