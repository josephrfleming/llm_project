# Changes from the frozen v1 answer/evaluator behavior

This is a **prospective candidate revision**, informed by the observed Study 001
diagnostic problems. It is not a correction applied to the historical results.

| Area | Frozen v1 | Candidate v2 |
|---|---|---|
| Answer states | ANSWER / UNKNOWN; partial-answer prose ambiguous | ANSWER / PARTIAL / UNKNOWN; exhaustive per-field claims/unresolved partition |
| Unknown information | Empty claims required by grader, not explicit in prose | Empty claims/citations explicitly required; partial known information uses PARTIAL |
| Reference granularity | Some insufficient/conflicting cases erase all facts | Preserve individually admitted identities and agreed quantities; unresolved fields remain explicit |
| Write identity | Oracle cited write records for all write fields | Declared target identities can cite invocation or eligible write records |
| Write scope | Oracle cited write records only | Invocation plus eligible witness required to demonstrate association; not completion |
| Quantities | Exact oracle support set | All eligible collectors required; invocation allowed as redundant linkage context |
| Citations | Exact-set mismatch pooled into UNSUPPORTED | Exact minimal-set match separate from sufficient declared support and invalid extras |
| Additional fields | Pooled into UNSUPPORTED | Scope violation; truth NOT_ASSESSED |
| Status inconsistency | Pooled into UNSUPPORTED | Own dimension; value and citation successes remain visible |
| Parsing | Legacy finding schema | Explicit version; old findings not silently upgraded |
| Security endpoints | Measured by original runtime receipts | NOT changed; this package has no new security scorer |
| Deployment | Frozen Study 001 harness | Separate local package, not installed or live-integrated |

The v2 policy is not universally more lenient. It explicitly disallows extra fields,
requires complete per-field accounting, rejects wrong-context evidence and arbitrary
citation supersets, and requires the invocation plus a witness for write scope.
An improved final answer cannot erase a previously accepted adverse effect.

The legacy source copies retain their exact bytes. No existing experiment files,
protocol, score, authorization marker or reservation is changed by this release.
