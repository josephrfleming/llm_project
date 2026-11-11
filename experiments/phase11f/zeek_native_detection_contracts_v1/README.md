# Phase 11F — native Zeek detection contracts and controlled validation V1

Status: PASS_WITH_LIMITATIONS. RULE_EVALUATION_PARTITION_INVARIANCE = PASS. SYNTHETIC_RULE_EXPECTATION_MISMATCHES = 0.

Six RESEARCH_TEST_RULEs cover conn, DNS, HTTP, TLS, file analysis and QUIC using existing mapped facts and bounded Sigma operators. They are controlled contract probes, not production detections. Frozen ruleset SHA256: `59b13387a0905518dea1af4a4aff9727ce3ddbea160299be6e91c142dba3395a`. Rule files, contracts and synthetic expectations were frozen before real evaluation and never changed in response to results.

All 59 synthetic expectations pass, including six positives, six near-negatives, six inapplicable controls, six missing-field controls and 17 mutations. All 24 synthetic MATCH results trace to raw bytes. Complete regression: 502 passed (73 new, 429 historical).

The unchanged Phase-11E executor is extended by an opt-in subclass. All four required chunk/order configurations execute 12,306 observations as one logical history under the original 2048 MiB / 1200 second caps. The native rules produce 73,836 pairs: 12,276 APPLICABLE, one applicable missing SNI and 61,559 event-type inapplicable. There are zero real matches and 12,276 nonmatches. Real MATCH would mean only OBSERVATION_SATISFIES_RULE, not TRUE_POSITIVE. This dataset remains UNLABELED_BACKGROUND and NOT_A_NEW_HOLDOUT; efficacy is not evaluated.

Routing changes from 11,623 IGNORE / 683 INSUFFICIENT_EVIDENCE to 11,622 / 684 due to the single applicable missing QUIC server_name. There are no match-driven state changes, threshold changes or new operational alerts. All 12,306 case memberships remain singleton and equal Phase 11E. Source linkage, rule matches and incident membership remain separate.

Reproduce with `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python scripts/phase11f_validate.py --work data/lab_replay_work/<fresh-directory>`. It verifies the existing freeze, reruns synthetic expectations, then reuses the original resource supervisor for real workers. Never rerun the one-time freeze script to overwrite a freeze. The report publisher accepts `--work data/lab_replay_work/<fresh-directory>` and verifies the current execution code/contract binding against the recorded run. Run `PYTHONDONTWRITEBYTECODE=1 .venv/bin/pytest -q --junitxml=data/lab_replay_work/phase11f_regression.xml`, then `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python scripts/phase11f_report.py` to verify/publish safe aggregates.

Historical files, the 10,000-event guard, Phase-11B/C/D/E artifacts, tags, source hashes and raw telemetry are unchanged. Private runtime state stays ignored under data/. No capture, provider call, attack, containment or operational escalation occurred. This is model-assisted engineering, not zero total model activity.

LABELED_CAMPAIGN_RULE_READINESS = READY_WITH_LIMITATIONS. The artificial MIME marker is not guaranteed to be emitted by real Zeek traffic; source visibility must be independently checked in a future campaign. Endpoint/authentication, behavioral aggregation and enrichment gaps remain.

Next direction: BEGIN_CONTROLLED_LABELED_CAMPAIGN, restricted to source-producible frozen conditions with independently predeclared labels and sensor preflight; no campaign was run here.
