# Phase 5 validation

CHANGE CLASS: EVIDENCE-FIRST SOC PHASE 5 — CONTEXT-AWARE CASE SELECTION V1.

Starting HEAD: `5eebb2bc0f7e2e2063cef73ab7c929c52962369a`. Branch: `phase5/contextual-case-selection`. One local implementation commit follows this baseline; its hash is reported by Git rather than embedded in its own committed artifacts. No push or deployment.

Core-case policy changed: **NO**. Every Phase-3 implementation file remains byte-identical. Threshold 4, machine-scoped identity, PID safeguards, username uncertainty, hard/soft distinctions and cross-clock comparisons remain unchanged. All six frozen packet and baseline byte streams reproduce exactly. The Phase-4D tag object remains `0641ef10b427ac3951a5aca00b3e9f08b56908ad`; all eleven historical tag objects are checked against explicit pins.

| Evaluation fixture | Source | Core | Context | Newly visible | Packet facts | Next checks | Claim edges | Raw coverage |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| clear_sequence | 3 | 3 | 0 | 0 | 11 | 3 | 49 | 3/3 |
| missing_link | 2 | 1 | 1 | 1 | 2 | 4 | 5 | 2/2 |
| competing | 2 | 2 | 0 | 0 | 5 | 2 | 19 | 2/2 |
| request_only | 1 | 1 | 0 | 0 | 3 | 3 | 13 | 1/1 |
| weakening | 2 | 2 | 0 | 0 | 5 | 3 | 16 | 2/2 |
| clock_ambiguity | 2 | 1 | 1 | 1 | 3 | 5 | 5 | 2/2 |

Packet facts count normalized fact entries in the unchanged selected packet. Newly visible refers to previously omitted relevant source events, not newly acquired data. Claim edges count the materialized graph's relationships, including requirements and assumptions. These counts are engineering measurements on six synthetic cases, not detection accuracy.

Exact context reasons and full source IDs are recorded in [measurements.json](../experiments/phase5/contextual_selection_v1/measurements.json). Missing-link uses expected category, external edges, near-threshold and weak shared-entity reasons. Clock-ambiguity uses expected category, weak literal similarity and unresolved-clock nominal neighborhood. Both remain outside core membership. The full entries include nonmembership reasons, clock scopes, identity basis, edge IDs and provenance.

Missing-link now supplies the previously hidden network observation and its soft score 3. This resolves the visibility requirement and materially informs process/network investigation; it does not establish a hard binding. Clock-ambiguity now supplies the hidden host-A process observation while preserving two machine-scoped process nodes, no connecting event edge and `ORDER_UNRESOLVED`. This resolves source visibility while leaving ordering and causal linkage unresolved. The Phase-4D labels remain `BASELINE_HAS_MEANINGFUL_INFORMATION_GAP` for these two historical baselines and `BASELINE_MOSTLY_SUFFICIENT` for the other four. Both historical omissions remain `EXPECTED_POLICY_BEHAVIOR`, with no demonstrated missed qualifying relationship.

Validation commands:

```text
.venv/bin/pytest -q
.venv/bin/python scripts/validate_phase5.py --verify
.venv/bin/python scripts/validate_phase5.py --post-commit
```

The complete suite passes: **227 tests**, including 18 Phase-5 tests and 209 Phase-1–4 regressions. Existing PyParsing deprecation warnings remain. Phase-5 tests cover both repairs, unchanged packets and memberships, cross-clock and machine identity safety, external and expected-category lookup, explicit weakening, ranking/ties, multiple candidates and duplicate suppression, time/display/category budgets, routed context, deferred/nonmember retrieval, all broker response states, full normalized and exact raw disclosure, all CLI levels, origin-neutral claims, unsupported completion and category rejection, missing/contradiction separation, provenance tampering and historical replay.

Historical preflight regression tests originally bind the Phase-4B branch, all prior tracked files, absolute fixture paths and a then-current tag set. Running those assertions directly against Phase 5 rejects intentional CLI/document changes and later tags. The new test-only fixture in `tests/unit/conftest.py` runs these five historical test modules in disposable local clones at V5 preflight commit `8eb3f8815a5bd40d63bfd8d3ded566dfa7f663d2`, using its real pinned tag objects and old branch. It retains original fixture paths through a symlink and relocates only test fixture-root checks; tokenizer and historical response bytes are copied locally and their existing hash checks remain active. No historical production validator, assertion or artifact is changed. Main-repository tag/response integrity is independently checked by the Phase-5 audit.

The audit preserves 501 historical tracked files byte-for-byte, plus historical runtime hashes from Phase-4C and V5 custody manifests. Only three pre-existing files change: CLI integration, progressive-disclosure documentation and roadmap. Phase-4C judgments, historical provider responses, source fixtures, raw evidence, Phase-4 packets and prior phase artifacts remain unchanged. It verifies six context/suggestion/claim bundle replays and twelve exact raw trace-backs while socket connection attempts are blocked and asserted zero. JSON schemas and six analyst text views also reproduce byte-for-byte. The post-commit check additionally requires a clean working tree and exactly one commit above the starting HEAD.

V1 limitations: source inventory uses a bounded nominal timestamp heuristic without asserting ordering; hypothesis-category presence is not predicate-level proof; no new source acquisition occurs; raw-only imports require a future raw-snapshot contract; broker result byte pagination and broad heterogeneous-history performance remain future work. The CLI selects the current journal, while historical investigation replay is available through the explicit API. No generic natural-language truth checker or web UI is claimed.

Recommended next phase: validate deterministic investigation on larger heterogeneous retained histories, measure context-budget usefulness and ranking, and improve source-scope/calibration contracts, pagination and historical navigation. Reconsider semantic model tasks only after a meaningful residual gap is demonstrated.

`LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE`

`FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET`

`PROVIDER_CALLS = 0`

No attack execution, malicious command execution, containment, firewall change, model-generated production claim, provider request or production deployment occurred.
