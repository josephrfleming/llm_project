"""Explicit successor contract, independent of the historical Security IR adapter."""
VERSION = 'zeek-native-evidence/1.0.0'
ZEEK_VERSION = '8.0.6'
TYPES = dict(conn='connection_summary', dns='dns_transaction', ssl='tls_handshake_observation',
             http='http_transaction', files='file_analysis_observation', quic='quic_protocol_observation')
TIME_MEANINGS = dict(conn='first packet', dns='earliest DNS protocol message for the entry',
    ssl='SSL connection first detected', http='request time', files='file first seen',
    quic='first QUIC packet for this entry', x509='current timestamp at certificate logging')
# Narrow mappings keep the Zeek source field name. Unlisted fields remain opaque.
FIELDS = {
 'conn': 'proto service duration orig_bytes resp_bytes conn_state local_orig local_resp missed_bytes history orig_pkts orig_ip_bytes resp_pkts resp_ip_bytes tunnel_parents',
 'dns': 'proto trans_id rtt query qclass qclass_name qtype qtype_name rcode rcode_name AA TC RD RA Z answers TTLs rejected',
 'ssl': 'version cipher curve server_name resumed last_alert next_protocol established ssl_history cert_chain_fps client_cert_chain_fps sni_matches_cert',
 'http': 'trans_depth method host uri referrer version user_agent origin request_body_len response_body_len status_code status_msg info_code info_msg tags username password proxied orig_fuids resp_fuids orig_filenames resp_filenames orig_mime_types resp_mime_types',
 'files': 'fuid source depth analyzers mime_type filename duration local_orig is_orig seen_bytes total_bytes missing_bytes overflow_bytes timedout parent_fuid',
 'quic': 'version client_initial_dcid client_scid server_scid server_name client_protocol history',
 # These families deliberately receive only partial identity/time mapping.
 'ntp': '', 'weird': '', 'x509': 'fingerprint',
}
ENDPOINT_FIELDS = ('id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p')
CONNECTION_FAMILIES = frozenset(('conn', 'dns', 'ssl', 'http', 'files', 'quic', 'ntp', 'weird'))
FIELDS = {k: frozenset(v.split()) | {'ts'} | (set(ENDPOINT_FIELDS) | {'uid'} if k in CONNECTION_FAMILIES else set()) for k,v in FIELDS.items()}
# The only consumers permitted in V1 are source views and sensor-report claims.
DOWNSTREAM_WHITELIST = ('source_view', 'sensor_report_claim_validation')
INCIDENT_RELATION_WHITELIST = ()
