"""Snort 3 alert_json observations; never verdicts or complete flow records."""
from ipaddress import ip_address
import math

TEXT = {
    "timestamp": "snort_timestamp", "iface": "sensor_interface",
    "proto": "network_protocol", "pkt_gen": "snort_pkt_gen", "dir": "snort_dir",
    "rule": "snort_rule", "action": "sensor_action", "msg": "alert_signature",
    "class": "snort_class", "service": "snort_reported_service",
}
INTEGER = {
    "flowstart_time": "snort_flowstart_time",
    "pkt_num": "snort_pkt_num", "pkt_len": "snort_pkt_len",
    "src_port": "src_port", "dst_port": "dst_port",
    "gid": "snort_gid", "sid": "snort_sid", "rev": "snort_rev",
    "priority": "snort_priority", "client_bytes": "snort_client_bytes",
    "server_bytes": "snort_server_bytes", "client_pkts": "snort_client_pkts",
    "server_pkts": "snort_server_pkts",
}


def snort_fields(obj):
    mapped = []
    for key, name in TEXT.items():
        value = obj.get(key)
        if value is not None:
            if not isinstance(value, str):
                raise ValueError("invalid Snort text field")
            mapped.append((name, value, key))
    for key, name in INTEGER.items():
        value = obj.get(key)
        if value is not None:
            if type(value) is not int or value < 0 or (key.endswith('_port') and value > 65535):
                raise ValueError("invalid Snort integer field")
            mapped.append((name, value, key))
    for key, name in (("src_addr", "src_ip"), ("dst_addr", "dst_ip")):
        value = obj.get(key)
        if value is not None:
            if not isinstance(value, str):
                raise ValueError("invalid Snort address field")
            ip_address(value)
            mapped.append((name, value, key))
    seconds = obj.get("seconds")
    if seconds is not None:
        if type(seconds) not in (int, float) or not math.isfinite(seconds):
            raise ValueError("invalid Snort epoch seconds")
        mapped.append(("snort_seconds", seconds, "seconds"))
    notes = ["Snort alert is a sensor observation, not a maliciousness verdict",
             "Snort alert telemetry does not establish complete connection or endpoint coverage"]
    if seconds is None:
        notes.append("Snort display timestamp retained without guessing year or timezone; epoch seconds unavailable")
    if obj.get("service") is not None:
        notes.append("snort_reported_service observes Snort's classification; independently verified service identity is unknown")
    if seconds is not None:
        notes.append("timestamp uses source-reported epoch seconds; display timestamp precision and clock accuracy are not inferred")
    is_alert = bool(obj.get("rule")) or all(obj.get(k) is not None for k in ("gid", "sid", "rev"))
    return "alert" if is_alert else "unknown", seconds, mapped, notes
