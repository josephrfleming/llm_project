"""Conservative sensor observations; full original object retained."""
from datetime import datetime, timezone
from evidence_first_soc.ingest import parse
from evidence_first_soc.ir import Event, Fact, Influence, Entity, Derivation, VERSION
from evidence_first_soc.provenance import stable_id

TAINTED = {"command_line", "image", "parent_image", "dns_name", "url", "filename", "user", "message", "http", "alert_signature"}

def normalize(ref, raw: bytes) -> Event:
    from evidence_first_soc.provenance import digest
    if digest(raw) != ref.sha256 or len(raw) != ref.byte_length:
        raise ValueError("normalizer input does not match raw reference")
    obj = parse(raw)
    facts, uncertainty = {}, []
    def add(name, value, path):
        if value is not None:
            facts[name] = Fact(value=value, source_path="/" + path, influenceability=Influence.ATTACKER_INFLUENCEABLE if name in TAINTED else Influence.UNKNOWN)
    event_type, timestamp = "unknown", None
    if ref.source == "snort":
        from evidence_first_soc.ingest.snort import snort_fields
        event_type, timestamp, mapped, notes = snort_fields(obj)
        uncertainty.extend(notes)
        for name, value, path in mapped:
            add(name, value, path)
    elif ref.source == "suricata":
        kind = obj.get("event_type")
        event_type = {"alert": "alert", "flow": "network_connection", "dns": "dns", "http": "network_connection", "fileinfo": "file"}.get(kind, "unknown")
        timestamp = obj.get("timestamp")
        for key, name in {"src_ip": "src_ip", "dest_ip": "dst_ip", "src_port": "src_port", "dest_port": "dst_port", "flow_id": "flow_id", "http": "http"}.items():
            add(name, obj.get(key), key)
        for section, key, name in [("dns", "rrname", "dns_name"), ("http", "url", "url"), ("fileinfo", "filename", "filename"), ("alert", "signature", "alert_signature")]:
            add(name, obj.get(section, {}).get(key), f"{section}/{key}")
    elif ref.source == "zeek":
        timestamp = obj.get("ts")
        kind = obj.get("_path") or ("dns" if "query" in obj else "conn" if "id.orig_h" in obj else None)
        event_type = {"conn": "network_connection", "dns": "dns", "notice": "alert", "files": "file", "ssh": "authentication"}.get(kind, "unknown")
        for key, name in {"id.orig_h": "src_ip", "id.resp_h": "dst_ip", "id.orig_p": "src_port", "id.resp_p": "dst_port", "query": "dns_name", "uid": "connection_uid", "auth_success": "auth_success", "msg": "message", "filename": "filename"}.items():
            add(name, obj.get(key), key)
    else:
        win = obj.get("data", {}).get("win", {})
        system = win.get("system", obj.get("System", {}))
        fields = win.get("eventdata", obj.get("EventData", obj))
        event_code = system.get("eventID", system.get("EventID", obj.get("EventID")))
        code = str(event_code)
        event_type = {"1": "process_creation", "3": "network_connection", "22": "dns", "11": "file", "23": "file", "26": "file", "4624": "authentication", "4625": "authentication"}.get(code, "alert" if ref.source == "wazuh" and "rule" in obj else "unknown")
        timestamp = fields.get("UtcTime", fields.get("utcTime", system.get("systemTime", obj.get("timestamp"))))
        time_created = system.get("TimeCreated")
        if timestamp is None and isinstance(time_created, dict):
            timestamp = time_created.get("SystemTime")
        system_prefix = "data/win/system/" if win else "System/" if "System" in obj else ""
        host_key = "computer" if "computer" in system else "Computer"
        add("host", system.get(host_key, obj.get("Computer")), system_prefix + host_key if host_key in system else "Computer")
        for key, name in {"ProcessGuid": "process_guid", "ParentProcessGuid": "parent_process_guid", "ProcessId": "pid", "ParentProcessId": "parent_pid", "Image": "image", "ParentImage": "parent_image", "CommandLine": "command_line", "User": "user", "TargetUserName": "user", "SourceIp": "src_ip", "DestinationIp": "dst_ip", "DestinationPort": "dst_port", "QueryName": "dns_name", "TargetFilename": "filename"}.items():
            actual = key if key in fields else key[0].lower() + key[1:]
            prefix = "data/win/eventdata" if win else "EventData" if "EventData" in obj else ""
            add(name, fields.get(actual), f"{prefix}/{actual}".lstrip("/"))
        add("message", system.get("message", obj.get("full_log")), system_prefix + "message" if "message" in system else "full_log")
    if timestamp is not None:
        if isinstance(timestamp, bool):
            raise ValueError("invalid boolean timestamp")
        if isinstance(timestamp, (int, float)):
            timestamp = datetime.fromtimestamp(timestamp, timezone.utc)
        else:
            timestamp = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                # Sysmon UtcTime explicitly specifies UTC; other naive times are ambiguous.
                if ref.source in ("sysmon", "wazuh") and ("UtcTime" in fields or "utcTime" in fields):
                    timestamp = timestamp.replace(tzinfo=timezone.utc)
                else:
                    raise ValueError("ambiguous timezone")
            timestamp = timestamp.astimezone(timezone.utc)
    else:
        uncertainty.append("timestamp unavailable; no temporal correlation")
    if event_type == "unknown":
        uncertainty.append("unsupported event type; original fields retained")
    entities = []
    if ref.source == "snort":
        for name in ("src_ip", "dst_ip"):
            if name in facts:
                entity = Entity(kind="ip", key=stable_id("ip", ref.sensor, str(facts[name].value)))
                if entity not in entities:
                    entities.append(entity)
    def value(key):
        return facts[key].value if key in facts else None
    host = value("host")
    if host is not None:
        entities.append(Entity(kind="host", key=stable_id("host", ref.sensor, str(host))))
        if value("process_guid"):
            entities.append(Entity(kind="process", key=stable_id("process", ref.sensor, str(host), str(value("process_guid")))))
        if value("user"):
            entities.append(Entity(kind="user", key=stable_id("user", ref.sensor, str(host), str(value("user")))))
    if value("pid") is not None and not value("process_guid"):
        uncertainty.append("PID alone is not a stable process identity")
    event_id = stable_id("event", ref.raw_record_id, VERSION)
    provenance = Derivation(source_event_ids=[ref.raw_record_id], transformation=f"normalize.{ref.source}", output_id=event_id, timestamp=ref.ingest_timestamp)
    return Event(event_id=event_id, timestamp=timestamp, source=ref.source, sensor=ref.sensor, event_type=event_type, entities=entities, provenance=provenance, parser_confidence=1.0 if event_type != "unknown" else 0.0, derivation=[provenance], raw_reference=ref, facts=facts, attacker_influenceability={k: v.influenceability for k, v in facts.items()}, uncertainty=uncertainty, original_fields=obj)
