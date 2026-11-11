# Phase 2 validation

Validated locally on 2026-09-07 with Python 3.14, pySigma 0.11.23, and PyYAML 6.0.3. No external models, live attack data, or response mechanisms were used.

Starting branch: `phase2/candidate-routing-sigma`. Starting HEAD: `5b2caa558f95d09a1a3f85b4ee7a7ed4eff77873`. The annotated `evidence-first-soc-phase1-v1` tag object is `9ec486d10583bf5f0eee61172d7f76f65bc62e98` and peels to that starting HEAD. The tag is preserved. The historical Path A repositories were not modified.

## Checks

```bash
.venv/bin/pytest -q
.venv/bin/python scripts/check_integrity.py
.venv/bin/python scripts/check_routing_integrity.py
.venv/bin/pip check
```

Full suite: **88 passed**, comprising all 29 original Phase-1 tests and 59 Phase-2 tests. No Phase-1 regressions. Phase-1 normalizer, storage, provenance, case/correlation code, original fixtures/tests, and seven original schemas are unchanged. CLI registration and schema-generation tooling were extended. The separate original integrity audit verifies 12 raw records/normalized observations and deterministic case replay.

Tests include supported Sigma operations and controls, missing/malformed fields, unsupported and malformed rules, exact rule hashes/version data, all five native relationship types, all five rarity features and minimum-history controls, disagreement, sensor severity, event_count boundaries and sensor separation, stable IDs and order-independent replay, policy/rule changes, immutable bundles, corruption rejection, candidate CLI inspection, case handoff, and four new schema contracts.

pySigma emits upstream pyparsing deprecation warnings under this environment; these do not fail tests. `pip check` reports no broken requirements. This is local compatibility validation, not a cross-version Python support matrix.

## Deterministic fixture report

`scripts/check_routing_integrity.py` reconstructs raw fixture bytes, routes the normalized events, reverses their input order, archives the run, replays it, and checks raw bytes again. `tests/fixtures/routing/validation_expected.json` records the engineering metrics:

| Metric | Result |
|---|---|
| Source events / candidate count | 8 / 8 |
| Candidates per source event | 1.0 |
| Rules loaded | 4 project fixture rules |
| Rule matches including event_count | 6 |
| INVESTIGATE / IGNORE | 5 / 3 |
| RETAIN / INSUFFICIENT_EVIDENCE | 0 / 0 in complete fixture corpus |
| Indeterminate / malformed / unsupported evaluations | 0 / 0 / 0 in complete fixture corpus |
| Missing-field frequency | Empty in complete fixture corpus |
| Candidate cases | 5 |
| Deterministic replay agreement | 1.0 (complete output equality) |
| Provenance completeness | 1.0 (all referenced raw evidence verified) |
| Raw records verified / bytes unchanged | 8 / true |

Separate unit fixtures exercise RETAIN, INSUFFICIENT_EVIDENCE, and nonzero missing/invalid outcomes; zero counts in the complete fixture corpus are not claims of operational coverage. Replay compares all candidates, components, reasons, and rule references, not just aggregate counts. No detection accuracy, F1, malicious probability, or calibrated risk is reported.

## Limits and next phase

Rules are synthetic and intentionally narrow. Correlation is batch-bounded and same-sensor; no clock reconciliation or cross-sensor identity resolution exists. Rarity is descriptive and uses only explicitly supplied history. Required-field gates are conservative. Candidate bundles repeat evidence, correlation scans are quadratic, and candidate IDs bind the full batch. Historical replay requires the matching implementation and preserved raw store. Bundle immutability and hashes detect inconsistency; they are not externally signed attestations against an attacker who can rewrite all local state.

Phase 3 should add indexed temporal/entity case graphs, explicit clock/identity uncertainty, reversible case grouping and typed hypothesis/support/contradiction interfaces. Retain candidate provenance and missing-evidence contracts. Stop before models or response execution.
