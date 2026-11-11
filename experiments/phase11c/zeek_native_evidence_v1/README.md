# Phase 11C — Zeek-native observations and source linkage V1

**PASS for bounded source mapping and linkage validation.** This is an engineering successor to Phase 11B, whose PASS_WITH_MATERIAL_LIMITATIONS, original compatibility snapshot and correction, full-input rejection, batch-local results, custody hashes and performance observations remain unchanged. Starting HEAD: `297d1c76eb67c91fd8ef1974f0d3f1570ada3fd6`. Branch: `phase11c/zeek-native-evidence`. New commit identity comes from Git; no new tag or push.

All 12,310 records are retained and independently byte-checked against both the authoritative source and readable replay copy. Counts: **11,623 ACCEPTED, 683 PARTIAL, 4 UNSUPPORTED**. Six native types distinguish conn, DNS, TLS, HTTP, files and QUIC. The 654 conn records are correctly typed connection_summary but remain PARTIAL because ip_proto is opaque in this narrow V1 mapping. NTP/weird/X509 remain partial; DHCP/packet_filter/reporter remain unsupported raw records. This classification is a successor contract, not a correction to historical outputs or a coverage score to maximize.

Each of 12,298 endpoint-bearing records has both originator and responder roles: 5,967 IPv4 and 6,331 IPv6 occurrences per role. Source spelling and local classifications are preserved; IP addresses are not stable machine identities and originator/responder is not attacker/victim or verified ownership.

The capture-wide index contains 654 scoped connection references, 22 file references and 4 certificate references. All **551 cross-family UID groups** are reproduced and resolved, with zero conflicts or unresolved reference targets in this capture. The 12 records without UID remain present. Connections have 12,298 record-membership links; HTTP/file links number 22 and TLS/certificate links number 6. These are source associations, not incident edges. Eighteen UID groups span historical batches; their 10,799 record occurrences are retrieved completely. Zero pairwise record edges are generated.

Canonical source-layer output is identical across four builds: chunks 250, 1, 97 and 1,024 with lexical, reversed and interleaved file orders. The complete reference audit validates 12,352 relationship claims and rejects 12,352 wrong-entity claims. It reconstructs all 680 reference views under two page sizes (2,990 pages, eight multi-page reconstructions). This establishes tested source-link partition invariance only.

Sample criteria were recorded before successor drill-down: minimum canonical ID per conn+DNS, conn+TLS, HTTP/file, QUIC, IPv6, repeated-transaction, unresolved/conflicting, certificate and missing-UID category. Eight available categories pass; unresolved/conflicting targets are absent in real data and covered synthetically. Eighteen sampled raw drill-down occurrences pass, with 314 valid sensor-report claims and 354 invalid type/semantic claims rejected. Selection IDs and detailed views remain local. The sample is source-view investigation, not a rerun of incident inference or routing.

The historical 12,298 singleton audit cases are not operational alerts. INVESTIGATE=0 remains the old routing result. The category-only network fixture rule legitimately reports missing Image on applicable connection observations; the old generic adapter also incorrectly brings 605 non-connection observations into that category. DNS remains outside the rule scope. No missing evidence was invented or recast as NO_MATCH.

Context enumeration is confirmed: 49 × 250 × 249 + 48 × 47 = 3,052,506 directed candidate occurrences, of which 2,620 are cross-family source-linked. All pairs lie inside the selector's 120-second source neighborhood; ROUTED_CONTEXT_ONLY admits them. Deferred context entries are still repeatedly materialized. The ranking implementation remains unchanged.

The mixed timestamp span remains 3213.132791 seconds. Source-specific timestamp meanings and within-file reversals are recorded separately from physical order. The `20min` label does not establish actual collection duration.

WHOLE_HISTORY_INCIDENT_REPLAY = NOT_EVALUATED_CAPACITY_LIMIT. The 10,000-event guard, ANCHOR_GATED_SOFT_PROMOTION, thresholds and safeguards remain unchanged. The source-view relations have no whitelisted incident consumer. No detection-efficacy, new holdout, benignness or operational-readiness claim follows from these measurements.

Measured primary mapping/index time: **7.679 seconds** (1,603 records/s). Main audit: **62.106 seconds**, single-process peak RSS **86,384 KiB**, including four index builds and independent raw reconstruction. Complete reference audit: **29.770 seconds**, peak **57,020 KiB**. Combined sequential audit-process time: **91.877 seconds**. These workloads differ from Phase 11B's exhaustive investigation; no like-for-like speedup is claimed. Full incident replay, exhaustive successor investigation, detection efficacy, combined system memory and family-specific CPU attribution are unmeasured.

Validation: 355 pre-existing tests and 29 synthetic successor tests passed. The full suite initially passed 382 tests; the final successor module passed all 29 after two additional binding/applicability regressions were added. Existing dependency deprecation warnings remain. Original files and tag targets are verified unchanged, source hashes rechecked, private derivatives ignored.

Run locally from the repository root:

```sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python scripts/phase11c_validate.py
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python scripts/phase11c_reference_audit.py
```

The primary script refuses reuse of its private work directory. For a reproducible isolated rerun pass the same fresh `--work data/lab_replay_work/phase11c_rerun` path to both scripts; aggregate reports are regenerated while historical reports remain preserved. Run scripts before the final integrity sealing step described in integrity_manifest.json. No source values need to be printed. Library consumers explicitly import evidence_first_soc.zeek_native; historical callers retain their old behavior. See source_mapping_contract.md and architecture_decision.md for source semantics and consumer restrictions.

LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE. FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET. EXPERIMENTAL_PROVIDER_CALLS = 0. ATTACK_EXECUTION = 0. CONTAINMENT_ACTIONS = 0. Codex assisted the engineering; this is not a claim of zero total model activity. No new capture, sensor changes or destination contacts occurred.

Next recommended system step: separately specify source-aware rule applicability, explicit connection-view consumers, and justified whole-history incident capacity/context eligibility changes. Stop after this implementation and bounded validation.
