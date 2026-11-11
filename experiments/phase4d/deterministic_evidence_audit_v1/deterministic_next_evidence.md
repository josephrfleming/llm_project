# Deterministic next-evidence candidates

`DETERMINISTIC_NEXT_EVIDENCE_FEASIBLE = YES` for generating state-triggered candidate checks in each of the six cases. Retrieval/execution feasibility is PARTIAL overall: current broker can disclose only selected-case catalog fields already represented, not acquire the proposed new telemetry. No check below was executed. These are audit recommendations, not claims that a new suggestion engine exists or that data can be obtained.

The exact trigger hypothesis/event/edge IDs and availability states are in [deterministic_next_evidence.json](deterministic_next_evidence.json). Categories come from `temporal_graph/hypotheses.py:EXPECTED/assess`, gaps from complete source/graph inventories, identity from scoped nodes and time from `time.compare`. Existing baseline disclosure_catalog entries are rereads, not discriminating new evidence. Repeated categories across hypotheses can be coalesced by a future renderer without losing trigger links.

## evaluation_capability_clear_sequence — YES

- Check authorization and maintenance records to distinguish administration from maintenance or unauthorized activity. **NOT_AVAILABLE_FROM_CURRENT_BROKER** Trigger: `hypothesis_de27614a9902cc08629b92ab3c66293109441bc1d911f22f0eca6f0a03cfce4a missing ANALYST_CONTEXT`.
- Check authorization and maintenance records to distinguish administration from maintenance or unauthorized activity. **NOT_AVAILABLE_FROM_CURRENT_BROKER** Trigger: `hypothesis_d4e905516d71b18cfb41a53230efb30822848ac4424616e945045c218dee78ae missing ANALYST_CONTEXT`.
- Check authorization and maintenance records to distinguish administration from maintenance or unauthorized activity. **NOT_AVAILABLE_FROM_CURRENT_BROKER** Trigger: `hypothesis_5740993b0bd6651844a7949df5cefe819651c316d281aeea4d2c4e7494690e32 missing ANALYST_CONTEXT`.
- Inspect file-creation telemetry tied to the observed process; do not assume a created file proves retrieval. **NOT_AVAILABLE_FROM_CURRENT_BROKER** Trigger: `hypothesis_47046718f4012017ae9c21cbad0d9a2855b30837b83e88e31cc1dc96b5a57ff3 missing FILE_OBSERVATION`.
- Obtain independently verified transfer/outcome evidence; no current sensor binding verifies completion. **NOT_AVAILABLE_FROM_CURRENT_BROKER** Trigger: `hypothesis_47046718f4012017ae9c21cbad0d9a2855b30837b83e88e31cc1dc96b5a57ff3 missing VERIFIED_OUTCOME`.
- Verify request-to-destination binding with DNS/HTTP/transfer evidence for the observed process; the connection alone does not bind the URL to its IP. **NOT_AVAILABLE_IN_SOURCE** Trigger: `Command URL and process-attributed connection exist, but target binding is unobserved`.

## evaluation_capability_missing_link — YES

- Review excluded same-host network event alongside the case without merging or asserting process causation. **AVAILABLE_IN_GRAPH_NOT_CURRENT_BROKER** Trigger: `Two external soft edges below grouping threshold`.
- Obtain process identity/connection attribution for the network record; inspect ancestry only if identity evidence makes it relevant. **NOT_AVAILABLE_IN_SOURCE** Trigger: `Network source lacks ProcessGuid`.

## evaluation_capability_competing — YES

- Check authorization and maintenance records to distinguish administration from maintenance or unauthorized activity. **NOT_AVAILABLE_FROM_CURRENT_BROKER** Trigger: `hypothesis_e45cec286c5da33be1c8899685a35b28a8bba08c874d5c0ad6e29acb22aeb021 missing ANALYST_CONTEXT`.
- Check authorization and maintenance records to distinguish administration from maintenance or unauthorized activity. **NOT_AVAILABLE_FROM_CURRENT_BROKER** Trigger: `hypothesis_546f1f2be14db6fd29befa364bafdb49a5b9d9119bc4a949fa08488900eafa05 missing ANALYST_CONTEXT`.
- Obtain finer timestamp precision if strict sequence matters; current one-second intervals touch. **NOT_AVAILABLE_IN_SOURCE** Trigger: `compare returns POSSIBLY_OVERLAPPING`.

## evaluation_capability_request_only — YES

- Inspect destination connection telemetry for the observed command process. **NOT_AVAILABLE_FROM_CURRENT_BROKER** Trigger: `hypothesis_5698d7670fa93db2facaa28ae9fa479562c22175962eb1ef37074371956cecbd missing NETWORK_OBSERVATION`.
- Inspect file-creation telemetry tied to the observed process; do not assume a created file proves retrieval. **NOT_AVAILABLE_FROM_CURRENT_BROKER** Trigger: `hypothesis_5698d7670fa93db2facaa28ae9fa479562c22175962eb1ef37074371956cecbd missing FILE_OBSERVATION`.
- Obtain independently verified transfer/outcome evidence; no current sensor binding verifies completion. **NOT_AVAILABLE_FROM_CURRENT_BROKER** Trigger: `hypothesis_5698d7670fa93db2facaa28ae9fa479562c22175962eb1ef37074371956cecbd missing VERIFIED_OUTCOME`.

## evaluation_capability_weakening — YES

- Retrieve any successful authentication record for the scoped session; preserve the observed failure as weakening. **NOT_AVAILABLE_FROM_CURRENT_BROKER** Trigger: `hypothesis_d33008a91cd29619a832f194e6a399689dd1abd8722ccd5f1900904927c42d1d missing AUTHENTICATION_OBSERVATION`.
- Check authorization and maintenance records to distinguish administration from maintenance or unauthorized activity. **NOT_AVAILABLE_FROM_CURRENT_BROKER** Trigger: `hypothesis_f46efb0151839caa0ba29adf0d302ff39bd912ee60cb5b971832bf80a93ee955 missing ANALYST_CONTEXT`.
- Resolve user identity with stable account evidence before attributing the failed authentication and process to one principal. **NOT_AVAILABLE_IN_SOURCE** Trigger: `USERNAME_OBSERVATION_ONLY unresolved nodes`.
- Obtain finer timestamp precision if strict sequence matters; current one-second intervals touch. **NOT_AVAILABLE_IN_SOURCE** Trigger: `compare returns POSSIBLY_OVERLAPPING`.

## evaluation_capability_clock_ambiguity — YES

- Review the host-A process singleton as separate context, retaining both host identities. **AVAILABLE_IN_GRAPH_NOT_CURRENT_BROKER** Trigger: `Equal GUID literal on distinct MachineGuid scopes`.
- Resolve offsets and uncertainty for sysmon:lab:heldout-machine-A and sysmon:lab:heldout-machine-B before comparing order. **NOT_AVAILABLE_IN_SOURCE** Trigger: `Cross-clock compare returns ORDER_UNRESOLVED`.
- Seek independent cross-host/session linkage before treating the two records as one activity. **NOT_AVAILABLE_IN_SOURCE** Trigger: `No shared scoped identity or graph relationship`.

No broad reputation lookup, automatic process-ancestry request or unrelated authentication collection is proposed solely to create more work. Missing categories are evidence requirements, not permission to query external systems.
