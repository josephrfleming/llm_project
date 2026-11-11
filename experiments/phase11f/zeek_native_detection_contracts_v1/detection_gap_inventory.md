# Detection gaps

These six RESEARCH_TEST_RULEs validate exact observable conditions. They are not a production detection catalog and do not provide coverage of malicious behavior.

| Gap | Evidence or capability needed | Disposition |
|---|---|---|
| Process launch, command line, persistence, endpoint file creation | Endpoint process/file/registry telemetry with stable identities | ENDPOINT_PROCESS_EVIDENCE_REQUIRED |
| Account use, authentication success, authorized session | Authentication source and identity bindings | AUTHENTICATION_EVIDENCE_REQUIRED |
| DNS frequency, entropy or aggregate behavior | Separately specified grouping, windows, duplicate handling and baselines | DNS_BEHAVIORAL_AGGREGATION_REQUIRED |
| TLS identity, certificate trust and ownership | Explicit certificate validation/enrichment contracts | TLS_ENRICHMENT_REQUIRED |
| Domain/IP reputation | Versioned, privacy-approved external intelligence; none queried here | EXTERNAL_REPUTATION_REQUIRED |
| Zeek count rules | Existing Sigma event_count only groups by Computer, which these observations do not provide | DEFERRED_UNSUPPORTED_RULE_SEMANTICS |
| General regex, joins, payload signatures or arbitrary Sigma modifiers | Outside current bounded Sigma subset | DEFERRED_UNSUPPORTED_RULE_SEMANTICS |
| DHCP, packet-filter and reporter semantics; richer weird/NTP/x509 behavior | Successor native mappings before rules | CURRENT_ZEEK_MAPPING_INSUFFICIENT |

No count rule, ATT&CK mapping, endpoint inference, enrichment provider or additional detection family was added in this phase.
