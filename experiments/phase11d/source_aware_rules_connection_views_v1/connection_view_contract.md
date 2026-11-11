# Connection view V1 contract

Recorded before rendered successor real-data views are inspected. `connection-view/1.0.0` consumes the unchanged `zeek-native-evidence/1.0.0` records and finalized source indexes.

CONNECTION_VIEW is a source-centered evidence container. It is not a CASE, ALERT, INCIDENT or HYPOTHESIS. It includes exactly the records with REPORTED_ON_ZEEK_CONNECTION to one scoped ZEEK_CONNECTION reference. File and certificate namespaces are never followed implicitly to expand membership. Missing UIDs yield no invented view. Conflicting endpoint assertions remain individually accessible and flagged; they cannot become a canonical machine identity.

Each view binds the source snapshot, scoped connection reference, canonical record IDs, count, family distribution, nonempty observation sections, conn summaries and raw locators. Conn facts expose available protocol/service, duration, directional byte/packet counts and local classifications with field bindings. Endpoint assertions preserve both roles and IPv4/IPv6 spelling. No process, user, ownership, authorization, maliciousness or outcome is inferred. PARTIAL/UNSUPPORTED diagnostics survive. Timestamp numeric spelling and family-specific meaning remain unchanged; capture duration remains unverified.

Only REPORTED_ON_ZEEK_CONNECTION is allowed for connection_view, source_link_next_evidence, connection_claims, connection_disclosure and connection_renderer. Source relations are excluded from the successor case-builder gateway. Historical graph schemas reject the new relation/node types; no historical consumer is given the source index or an augmented graph. The generic all-hard-edge historical grouping behavior is preserved and documented as unsafe to extend without a new contract.

Mechanical next-evidence requirements are explicit native categories. Exact linked and appropriately typed evidence yields AVAILABLE_VIA_SOURCE_LINK with record IDs and partial markers. Collected but semantically unmapped evidence yields SOURCE_COLLECTED_BUT_UNSUPPORTED; absent source family yields SOURCE_NOT_COLLECTED. A collected family with no exact linked target, or a conflicting connection, yields UNRESOLVED. Already-present IDs may be excluded. Availability is not usefulness; file-analysis availability cannot satisfy endpoint file creation or VERIFIED_OUTCOME.

Association claims explicitly name SENSOR_REPORTED_ASSOCIATION_WITH_ZEEK_CONNECTION, source type, source record, scoped connection and relation. Validation checks all bindings and original UID. Shared UID never supplies DNS-query/TLS-SNI equality, malicious causality, authorization, transfer completion or file creation.

Navigation:

- Level 0: available conn summary, record count, reference status and uncertainty.
- Level 1: actual source-family counts.
- Level 2: paged typed observation IDs, dispositions and raw locators.
- Level 3: selected structured source facts, endpoints, timestamp and locator.
- Level 4: complete unchanged native observation.
- Level 5: byte-verified original source record, including line ending.

Every selected record must be a member of the scoped reference. Cursors bind snapshot and reference. JSON escaping prevents terminal control injection in rendering. Private rendered output is written only under ignored local data storage. Cases retain their existing independent navigation.

Predeclared sample: select the lexically minimum hashed scoped connection reference in each eligible category: DNS-only protocol (conn+DNS allowed, no other protocol family); DNS+TLS; DNS+QUIC; HTTP-bearing; file-associated; IPv6-heavy (both endpoint roles IPv6 on a majority of member records); repeated DNS transactions; and one of the 18 historical cross-batch groups. Empty categories are reported unavailable, not substituted. Safe IDs and selection counts are recorded before rendering. This is previously inspected UNLABELED_BACKGROUND development data, not a new holdout or efficacy sample.

Partition validation renders every scoped reference in each of the four independently chunked/file-ordered Phase 11C indexes, after rechecking each canonical source snapshot. Rendered canonical JSON excludes wall time and preserves ordered source lists. This verifies connection-view partition invariance, not incident correlation invariance.
