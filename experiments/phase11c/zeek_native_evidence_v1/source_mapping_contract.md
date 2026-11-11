# Zeek native evidence V1 — source contract

Contract recorded before successor result processing. Version `zeek-native-evidence/1.0.0`, source Zeek **8.0.6**. The historical adapter and Security IR remain selectable through their unchanged entry points. This opt-in layer reuses IR Fact/OBSERVED and immutable Typed models; its Observation type is deliberately separate because the historical Event union cannot express these six meanings.

Reviewed installed definitions under `/usr/share/zeek/` and matching official references:

- [Connection](https://docs.zeek.org/en/v8.0.6/scripts/base/protocols/conn/main.zeek.html)
- [DNS](https://docs.zeek.org/en/v8.0.6/scripts/base/protocols/dns/main.zeek.html)
- [HTTP](https://docs.zeek.org/en/v8.0.6/scripts/base/protocols/http/main.zeek.html)
- [TLS](https://docs.zeek.org/en/v8.0.6/scripts/base/protocols/ssl/main.zeek.html)
- [Files](https://docs.zeek.org/en/v8.0.6/scripts/base/frameworks/files/main.zeek.html)
- [QUIC](https://docs.zeek.org/en/v8.0.6/scripts/base/protocols/quic/main.zeek.html)
- Extensions: `base/protocols/http/entities.zeek`, `base/protocols/ssl/files.zeek`, `base/files/x509/main.zeek`. Installed file hashes are recorded in the integrity manifest.

Every table row maps to a **sensor-reported** Fact under the identical source field name, unless a target is explicitly specified. Missing values are absent facts, never inferred defaults. Missing core fields produce PARTIAL. Unknown fields remain in original_fields and unmapped_fields and produce PARTIAL for the six mapped families. Other retained families are deliberately partial or unsupported. Source type correctness does not imply field completeness. Facts do not establish independent truth.

Every fact is bound through its Observation to SOURCE_RECORD_ID and a locator containing sensor/capture scope, family, source file, whole-file SHA256, physical line, byte offset/length, and raw SHA256. Source path on the Fact identifies the exact JSON key. Raw includes the line ending. The timestamp numeric spelling is retained independently. No raw values are published here.

| Source family | Source field | Source meaning | Target / limitation |
|---|---|---|---|
| conn | record | Connection/flow summary | connection_summary; UDP/ICMP are flows; ICMP endpoint numbers represent type/code |
| dns | record | DNS message transaction observation | dns_transaction; repeated messages on a UID remain distinct |
| ssl | record | Handshake/session observation | tls_handshake_observation; no application completion claim |
| http | record | Request/response transaction metadata | http_transaction; not authorization or verified endpoint execution |
| files | record | Sensor file analysis | file_analysis_observation; not endpoint file creation |
| quic | record | QUIC analyzer entry | quic_protocol_observation; multiple entries can share a UDP connection |
| conn,dns,ssl,http,files,quic,ntp,weird | uid | Source connection identifier | scoped ZEEK_CONNECTION + REPORTED_ON_ZEEK_CONNECTION; missing UID means unavailable linkage |
| same | id.orig_h/id.orig_p; id.resp_h/id.resp_p | Source originator/responder address and endpoint number | Endpoint roles plus IP_ADDRESS references; retain IPv4/IPv6 spelling, no machine/ownership attribution |
| conn | ts | First packet time | timestamp_numeric + field locator |
| dns | ts | Earliest DNS message time for the entry | timestamp_numeric; not necessarily response time |
| ssl | ts | Initial detection time for TLS/SSL | timestamp_numeric; not completion |
| http | ts | Request time | timestamp_numeric; not response completion |
| files | ts | File first seen | timestamp_numeric; not disk creation |
| quic | ts | First QUIC packet for this entry | timestamp_numeric; not first packet for every other analyzer |
| x509 | ts | Current certificate logging timestamp | partial source timestamp; certificate validity dates remain opaque |
| ntp,weird | ts | Source numeric timestamp | partial, family-specific time interpretation not mapped |
| conn,dns | proto | Transport protocol | source field; not application identity |
| conn | service, history, conn_state | Detected analyzers, packet-state history, connection state | source summary; not benignness |
| conn | duration | Connection interval, with Zeek trailing-packet caveat | interval fact; not capture duration |
| conn | orig_bytes,resp_bytes | Directional payload byte estimates | sensor counts, not verified file sizes |
| conn | orig_pkts,resp_pkts,orig_ip_bytes,resp_ip_bytes | Directional packet/IP byte counters | counts depend on analyzer visibility |
| conn | missed_bytes | Content gaps | does not precisely measure global loss |
| conn | local_orig,local_resp | Site::local_nets classification | source bool; ownership/site config not verified |
| conn | tunnel_parents | Encapsulating connection UIDs | retained fact only; parent traversal not implemented in V1 |
| dns | trans_id,rtt | Message transaction number and request-to-answer delay | neither is a record key |
| dns | query,qclass,qclass_name,qtype,qtype_name | Question name, class and type | reported request, not domain ownership |
| dns | rcode,rcode_name,rejected | Response code and rejection indication | success is not authorization |
| dns | AA,TC,RD,RA,Z | DNS header bits | reported flags, not verified authority |
| dns | answers,TTLs | Answer summaries and corresponding caching intervals | no truth/ownership inference |
| ssl | version,cipher,curve,next_protocol | Server-selected negotiation parameters | negotiation metadata only |
| ssl | server_name | Client-requested SNI | not authenticated identity |
| ssl | resumed,last_alert,established,ssl_history | Session reuse, last alert, handshake establishment and packet history | established does not imply file transfer completion |
| ssl | cert_chain_fps,client_cert_chain_fps | Ordered server/client certificate fingerprints | ZEEK_CERTIFICATE references; no implicit FUID relation |
| ssl | sni_matches_cert | Sensor name/certificate comparison | not authorization or certificate trust |
| http | trans_depth,method,version | Transaction depth, request verb, reply version | depth is not a global record key |
| http | host,uri,referrer,user_agent,origin,proxied | Reported HTTP headers/request URI | source-controlled text, not verified identities |
| http | request_body_len,response_body_len | Uncompressed body sizes observed | not endpoint file creation |
| http | status_code,status_msg,info_code,info_msg,tags | Response/informational status and sensor tags | protocol status not benignness |
| http | username,password | HTTP basic-auth values if captured | private; no verified account binding |
| http | orig_fuids,resp_fuids | Ordered request/response entity file IDs | HTTP_REFERENCES_ZEEK_FILE with direction field and position retained |
| http | orig_filenames,resp_filenames,orig_mime_types,resp_mime_types | Entity metadata lists | reported metadata; lists may be capped |
| files | fuid,parent_fuid | Analyzed file ID, enclosing analyzed file ID | ANALYZES_ZEEK_FILE / EXTRACTED_FROM_ZEEK_FILE; absent target remains unresolved |
| files | source,depth,analyzers | Data input source, nesting/request depth, analysis types | no endpoint execution |
| files | mime_type,filename | Sensor content classification, source-provided name | name is not a disk path assertion |
| files | duration,seen_bytes,total_bytes,missing_bytes,overflow_bytes,timedout | Analysis interval, processed/expected/gap/undelivered bytes, timeout | visibility and reassembly limitations remain |
| files | is_orig,local_orig | Sender connection role; sender site classification | no attacker/victim or ownership inference |
| quic | version | Version in initial client packet | QUIC version, not TLS version |
| quic | client_initial_dcid,client_scid,server_scid | Protocol packet-protection/connection ID fields | facts only; never used as Zeek connection UID |
| quic | server_name,client_protocol,history | Client SNI, first ALPN, packet history | no operation completion inference |
| x509 | fingerprint | Certificate fingerprint using configured hash function | REPORTS_ZEEK_CERTIFICATE; certificate namespace distinct from file/UID |

Certificate joins are scoped to this sensor/capture and the matching SSL/X509 source contract. Hash algorithm configuration is not independently attested; string equality is a reported identifier association, not cryptographic trust. No older-version `cert_chain_fuids` or `conn_uids` fields are assumed. Those fields, if encountered, remain opaque in V1.

Conflicting nonmissing endpoint/protocol values on one scoped UID preserve every record, flag the reference CONFLICTING, and do not select a canonical endpoint tuple or promote incident membership. Missing conn/file/certificate defining records produce UNRESOLVED references; their source associations remain retrievable. Keyset pages require a finalized capture snapshot; new ingestion invalidates it. Finalization does not prove the supplied capture is complete outside its custody inventory.

Only source_view and sensor_report_claim_validation may consume V1 relations. The incident relation whitelist is empty. General provenance, sensors, raw records and these references cannot alter ANCHOR_GATED_SOFT_PROMOTION, thresholds, clock or identity safeguards.
