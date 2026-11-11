# Passive sensor scope decision

RECOMMENDED_NEXT_PASSIVE_SOURCE = ADD_ZEEK_PASSIVE_TELEMETRY

Snort alert_json is useful as an IDS-alert source but is too sparse, under the
current real background capture, to serve as the sole general network-telemetry
source for Phase 11. This finding is scoped to this capture and configuration;
it does not diminish Snort's future role as an alert sensor.

The next preferred collection path is Zeek passive telemetry. The system needs
routine connection/DNS/TLS/HTTP metadata independently of whether a signature
fires. Zeek documents conn.log, dns.log, ssl.log and http.log as common logs.
Availability of specific metadata still depends on observed protocols, encryption
and collection visibility; this recommendation does not promise HTTP contents
inside encrypted TLS. Source: [Zeek common logs](https://docs.zeek.org/en/current/reference/logs/index.html).

If Zeek is unavailable or impractical, the second-best passive path is a bounded
libpcap capture with TShark field extraction for visible protocol metadata and
explicit connection aggregation. TShark can capture or read saved packets and
export selected fields. This would require a separately designed metadata schema,
provenance handling and adapter; it is not assumed to provide Zeek's connection
log semantics. Source: [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html).
No installation or capture for either path was performed.

The architectural direction is **Snort alerts + richer passive network metadata**.
Keep Snort as a complementary alert sensor. In a future implementation, retain
each source's identifiers, timestamps, raw references and uncertainty when
correlating records; do not replace Snort or reinterpret missing alerts as a verdict.

The earlier readiness audit records a Suricata/Vectorscan conflict with the
installed Snort/Hyperscan stack. No dependency replacement is proposed here.
This task ends with a recommendation; Zeek installation, alternative collection,
schema implementation and another capture are outside this accounting task.
