"""Strict parsers for the supported collision inventory transcript profile."""

import ipaddress
import json
import re
from uuid import UUID
from xml.etree import ElementTree

NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127}")
MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def name(value):
    require(isinstance(value, str) and NAME.fullmatch(value), f"invalid name: {value!r}")
    return value


def uuid(value, version=None):
    parsed = UUID(value)
    require(str(parsed) == value and (version is None or parsed.version == version),
            f"invalid UUID: {value!r}")
    return value


def decode(raw):
    value = raw.decode("utf-8", errors="strict")
    require("\x00" not in value and "\ufffd" not in value, "invalid text")
    return value


def catalogue(raw, validate, limit):
    rows = decode(raw).splitlines()
    require(len(rows) <= limit, "catalogue ceiling")
    values = [validate(row) for row in rows]
    require(len(set(values)) == len(rows), "duplicate catalogue identity")
    return sorted(values)


def info(raw, identity, domain=False):
    rows = {}
    for line in decode(raw).splitlines():
        key, sep, value = line.partition(":")
        require(sep and key not in rows and len(value) <= 4096, "malformed info row")
        rows[key] = value.strip()
    keys = {"Name", "UUID", "Persistent", "Autostart"}
    if domain:
        keys |= {"Id", "State"}
        optional = {"CPU(s)", "CPU time", "Max memory", "Used memory", "Security model",
                    "Security DOI", "Security label", "Managed save", "Messages"}
        require(rows.get("State") in {"running", "shut off", "paused", "blocked",
                                      "in shutdown", "crashed", "pmsuspended"}, rows)
        active = rows["State"] in {"running", "paused", "blocked", "in shutdown", "pmsuspended"}
        require(bool(re.fullmatch(r"[0-9]+", rows.get("Id", ""))) if active
                else rows.get("Id") == "-", rows)
        rows.pop("CPU time", None)
    else:
        keys.add("Active")
        optional = {"Bridge"}
        require(rows.get("Active") in {"yes", "no"}, rows)
        active = rows["Active"] == "yes"
        if "Bridge" in rows:
            name(rows["Bridge"])
    require(keys <= rows.keys() <= keys | optional, rows)
    require(uuid(rows["UUID"]) == identity, rows)
    name(rows["Name"])
    require(rows["Persistent"] in {"yes", "no"} and rows["Autostart"] in
            {"yes", "no", "enable", "disable"}, rows)
    require(active or rows["Persistent"] == "yes", rows)
    return dict(rows, active=active, persistent=rows["Persistent"] == "yes")


def xml(raw, root_tag):
    text = decode(raw)
    require("<!" not in text and "<?" not in text.removeprefix('<?xml version="1.0"?>'),
            "unsupported XML declaration, directive or entity definition")
    root = ElementTree.fromstring(text)
    require(root.tag == root_tag, "wrong XML root")
    stack = [(root, 1)]
    count = 0
    while stack:
        node, depth = stack.pop()
        count += 1
        require(count <= 4096 and depth <= 32 and len(node.attrib) <= 32, "XML ceiling")
        require(all(len(x) <= 4096 for x in
                    [node.tag, node.text or "", node.tail or "", *node.attrib, *node.attrib.values()]),
                "XML string ceiling")
        stack.extend((child, depth + 1) for child in node)
    return root


def tree(node):
    return (node.tag, tuple(sorted(node.attrib.items())), (node.text or "").strip(),
            tuple(tree(child) for child in node), (node.tail or "").strip())


def identity(root, observed):
    for tag, key in (("name", "Name"), ("uuid", "UUID")):
        children = root.findall(tag)
        require(len(children) == 1 and not children[0].attrib and not len(children[0])
                and children[0].text == observed[key], "XML identity contradiction")


def interval(prefix):
    return (prefix.version, int(prefix.network_address), int(prefix.broadcast_address))


def span(start, end=None):
    require(type(start) is str and (end is None or type(end) is str), "address must be text")
    a, b = ipaddress.ip_address(start), ipaddress.ip_address(end if end is not None else start)
    require(a.version == b.version and int(a) <= int(b), "invalid address interval")
    return (a.version, int(a), int(b))


NETWORK_SCHEMA = {
    "network": ("", "name uuid bridge forward ip route mac domain mtu"),
    "name": ("", ""), "uuid": ("", ""),
    "bridge": ("name stp delay macTableManager zone", ""),
    "forward": ("mode dev managed", "interface nat pf driver"),
    "interface": ("dev", ""), "pf": ("dev", ""), "driver": ("name", ""),
    "nat": ("ipv6", "address port"), "port": ("start end", ""),
    # The only supported network address element is forward/nat/address.
    "address": ("start end", ""),
    "ip": ("family address netmask prefix localPtr", "dhcp tftp"),
    "dhcp": ("", "range host bootp"), "range": ("start end", ""),
    "host": ("mac name ip id", ""), "bootp": ("file server", ""),
    "tftp": ("root", ""),
    "route": ("family address prefix netmask gateway metric", ""),
    "mac": ("address", ""), "domain": ("name localOnly", ""), "mtu": ("size", ""),
}
NETWORK_SINGLE = {"bridge", "forward", "mac", "domain", "mtu", "dhcp", "tftp", "bootp"}
FORWARD_CHILDREN = {
    "nat": {"interface", "nat"}, "route": {"interface"}, "open": set(),
    "bridge": {"interface"}, "private": {"interface", "pf"}, "vepa": {"interface", "pf"},
    "passthrough": {"interface", "pf"}, "hostdev": {"pf", "driver"},
}


def network_xml(raw, observed):
    root = xml(raw, "network")
    identity(root, observed)
    allocations = []
    devices = set()
    for node in root.iter():
        require(node.tag in NETWORK_SCHEMA, tree(node))
        attrs, children = NETWORK_SCHEMA[node.tag]
        require(node.attrib.keys() <= set(attrs.split()), tree(node))
        require(not (node.text or "").strip() or node.tag in {"name", "uuid"}, tree(node))
        require(not (node.tail or "").strip(), tree(node))
        tags = [child.tag for child in node]
        require(set(tags) <= set(children.split()), tree(node))
        require(all(tags.count(tag) <= 1 for tag in NETWORK_SINGLE), tree(node))
        if node.tag in {"bridge", "interface", "pf"}:
            devices.add(name(node.get("name" if node.tag == "bridge" else "dev")))
        if node.get("dev") is not None:
            devices.add(name(node.get("dev")))
        if node.tag == "forward":
            mode = node.get("mode", "nat")
            require(mode in FORWARD_CHILDREN and set(tags) <= FORWARD_CHILDREN[mode],
                    ("unsupported forwarding relationship", tree(node)))
            require(not {"interface", "pf"} <= set(tags), tree(node))
        if node.tag == "address":
            require(node.attrib.keys() == {"start", "end"}, tree(node))
        if node.tag in {"ip", "route"}:
            require(not ("prefix" in node.attrib and "netmask" in node.attrib), tree(node))
            address = ipaddress.ip_address(node.attrib["address"])
            family = node.get("family", "ipv4")
            require(family == f"ipv{address.version}", tree(node))
            mask = node.get("prefix", node.get("netmask"))
            require(mask is not None, tree(node))
            prefix = ipaddress.ip_network(f"{address}/{mask}", strict=node.tag == "route")
            allocations.append(interval(prefix))
            if node.tag == "route":
                gateway = span(node.attrib["gateway"])
                require(gateway[0] == address.version, tree(node))
                allocations.append(gateway)
            for child in node.findall("./dhcp/*"):
                if child.tag == "range":
                    pool = span(child.attrib["start"], child.attrib["end"])
                elif child.tag == "host":
                    pool = span(child.attrib["ip"])
                elif "server" in child.attrib:
                    pool = span(child.attrib["server"])
                else:
                    continue
                require(pool[0] == address.version, tree(child))
                allocations.append(pool)
    for node in root.findall("./forward/nat/address"):
        allocations.append(span(node.attrib["start"], node.attrib["end"]))
    bridge = root.find("bridge")
    return {"tree": tree(root), "devices": sorted(devices), "allocations": sorted(allocations),
            "bridge": None if bridge is None else bridge.get("name")}


NIC_SCHEMA = {
    "mac": "address", "model": "type", "source": "network bridge dev mode portgroup portid",
    "target": "dev managed", "address": "type domain bus slot function multifunction",
    "link": "state", "alias": "name", "driver": "name queues", "mtu": "size",
}


def domain_xml(raw, observed, mac, live):
    root = xml(raw, "domain")
    identity(root, observed)
    if root.get("id") is not None:
        require(live and root.get("id") == observed["Id"], "domain id contradiction")
    require(len(root.findall("devices")) == 1, "ambiguous domain devices")
    nics = []
    macs = []
    source_networks = []
    require(len(root.findall(".//interface")) == len(root.findall("./devices/interface")),
            "unexpected domain interface placement")
    for nic in root.findall("./devices/interface"):
        require(not (nic.text or "").strip() and not (nic.tail or "").strip(), tree(nic))
        require(nic.attrib.keys() <= {"type", "managed", "trustGuestRxFilters"}
                and nic.get("type") in {"network", "bridge", "direct", "user"}, tree(nic))
        tags = [child.tag for child in nic]
        require(len(set(tags)) == len(tags) and "mac" in tags and "model" in tags, tree(nic))
        for child in nic:
            require(not len(child) and not (child.text or "").strip() and
                    not (child.tail or "").strip() and child.attrib.keys() <=
                    set(NIC_SCHEMA.get(child.tag, "").split()) and child.tag in NIC_SCHEMA, tree(nic))
        source = nic.find("source")
        if nic.get("type") != "user":
            source_field = {"network": "network", "bridge": "bridge", "direct": "dev"}[nic.get("type")]
            require(source is not None and source_field in source.attrib, tree(nic))
            for key in {"network", "bridge", "dev", "portgroup"} & source.attrib.keys():
                name(source.attrib[key])
        for field in ("target", "model", "link"):
            component = nic.find(field)
            if component is not None:
                key = {"target": "dev", "model": "type", "link": "state"}[field]
                name(component.attrib[key])
        require(nic.find("link") is None or nic.find("link").get("state") in {"up", "down"},
                tree(nic))
        actual_mac = nic.find("mac").get("address", "")
        require(MAC.fullmatch(actual_mac), tree(nic))
        macs.append(actual_mac)
        if nic.get("type") == "network":
            source_networks.append((actual_mac, source.attrib["network"]))
        nics.append(tree(nic))
    require(len(macs) == len(set(macs)) and macs.count(mac) == 1, "selected MAC mismatch")
    return {"nics": sorted(nics), "macs": sorted(macs), "source_networks": sorted(source_networks)}


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def json_rows(raw):
    def pairs(items):
        result = dict(items)
        require(len(result) == len(items), "duplicate JSON key")
        return result

    def bad(value):
        raise ValueError(f"unsupported JSON number {value}")

    result = json.loads(decode(raw), object_pairs_hook=pairs, parse_float=bad, parse_constant=bad)
    require(type(result) is list and all(type(row) is dict for row in result), "JSON row array required")
    stack = [(result, 0)]
    count = 0
    while stack:
        value, depth = stack.pop()
        count += 1
        require(depth <= 16 and count <= 100000, "JSON structural ceiling")
        if isinstance(value, dict):
            stack.extend((item, depth + 1) for item in (*value, *value.values()))
        elif isinstance(value, list):
            stack.extend((item, depth + 1) for item in value)
        elif isinstance(value, str):
            require(len(value) <= 4096 and "\x00" not in value and "\ufffd" not in value and
                    not any(0xD800 <= ord(c) <= 0xDFFF for c in value), "invalid JSON string")
        elif type(value) is int:
            require(-(2**63) <= value < 2**64, "JSON integer ceiling")
    return result


def fields(row, optional, needed=""):
    required = set(needed.split())
    require(required <= row.keys() <= required | set(optional.split()), row)


def capped(items, maximum):
    require(len(items) <= maximum, f"row ceiling {maximum}")
    return items


def integer(value, lower=0, upper=2**32-1):
    require(type(value) is int and lower <= value <= upper, f"invalid integer: {value!r}")
    return value


TABLES = {254: "main", 255: "local", 253: "default", "main": "main", "local": "local",
          "default": "default"}


def table(value, row):
    require(type(value) in {int, str} and value in TABLES, row)
    return TABLES[value]


def flags(value):
    require(type(value) is list and all(type(flag) is str and NAME.fullmatch(flag)
                                        for flag in value), "invalid flags")
    require(len(set(value)) == len(value), "duplicate flags")
    return sorted(value)


def parse_links(rows):
    result = {}
    indices = set()
    for row in capped(rows, 128):
        fields(row, "flags mtu qdisc operstate linkmode group txqlen link_type address broadcast "
                    "master link link_index promiscuity allmulti min_mtu max_mtu num_tx_queues "
                    "num_rx_queues gso_max_size gso_max_segs tso_max_size tso_max_segs "
                    "gro_max_size gso_ipv4_max_size gro_ipv4_max_size linkinfo proto_down "
                    "carrier_changes carrier_up_count carrier_down_count stats stats64",
               "ifindex ifname")
        iface = name(row["ifname"])
        index = integer(row["ifindex"], 1)
        require(iface not in result and index not in indices, "duplicate link identity")
        indices.add(index)
        linkinfo = row.get("linkinfo", {})
        require(type(linkinfo) is dict, row)
        fields(linkinfo, "info_kind info_data info_slave_kind info_slave_data")
        require(linkinfo.get("info_kind") in {None, "bridge", "tun", "veth", "dummy", "macvtap",
                                              "macvlan", "vlan"} and
                linkinfo.get("info_slave_kind") in {None, "bridge"}, row)
        # Retain the entire kind payload in drift comparison. Only the recognized
        # kinds above are admitted. No routing domain is inferred from it.
        normalized = {k: v for k, v in row.items() if k not in
                      {"stats", "stats64", "carrier_changes", "carrier_up_count", "carrier_down_count"}}
        if "flags" in row:
            normalized["flags"] = flags(row["flags"])
        result[iface] = normalized
    for row in result.values():
        require("master" not in row or row["master"] in result, row)
        if "master" in row:
            require(result[row["master"]].get("linkinfo", {}).get("info_kind") == "bridge", row)
    return result


def parse_addresses(rows, links):
    allocations, addresses = [], {}
    for row in capped(rows, 128):
        fields(row, "flags mtu qdisc operstate group txqlen link_type address broadcast master",
               "ifindex ifname addr_info")
        iface = row["ifname"]
        index = integer(row["ifindex"], 1)
        require(iface in links and iface not in addresses and
                index == links[iface]["ifindex"], row)
        for key in ("master", "link_type", "address", "broadcast"):
            if key in row:
                require(row[key] == links[iface].get(key), row)
        require(type(row["addr_info"]) is list, row)
        records = []
        for address in row["addr_info"]:
            fields(address, "broadcast scope label flags dynamic noprefixroute temporary "
                            "deprecated tentative dadfailed mngtmpaddr stable-privacy secondary "
                            "valid_life_time preferred_life_time peer", "family local prefixlen")
            family = {"inet": 4, "inet6": 6}[address["family"]]
            require(type(address["local"]) is str, address)
            local = ipaddress.ip_address(address["local"])
            require(local.version == family, address)
            length = integer(address["prefixlen"], 0, local.max_prefixlen)
            allocations.append(interval(ipaddress.ip_network(f"{local}/{length}", strict=False)))
            for key in ("peer", "broadcast"):
                if key in address:
                    endpoint = span(address[key])
                    require(endpoint[0] == family, address)
                    allocations.append(endpoint)
            normalized = {k: v for k, v in address.items()
                          if k not in {"valid_life_time", "preferred_life_time"}}
            if "flags" in address:
                normalized["flags"] = flags(address["flags"])
            records.append(normalized)
        addresses[iface] = sorted(records, key=canonical)
    require(addresses.keys() == links.keys(), "incomplete address/link relation")
    capped([r for records in addresses.values() for r in records], 512)
    return addresses, allocations


def parse_routes(rows, family, links):
    result, allocations = [], []
    for row in capped(rows, 2048):
        fields(row, "table type protocol scope metric gateway dev prefsrc src flags "
                    "pref expires mtu advmss hoplimit", "dst")
        actual_table = table(row.get("table", "main"), row)
        route_type = row.get("type", "unicast")
        require(route_type in {"unicast", "local", "broadcast", "multicast", "blackhole",
                               "unreachable", "prohibit", "throw", "nat", "anycast"}, row)
        require(type(row["dst"]) is str, row)
        route = ipaddress.ip_network(
            ("0.0.0.0/0" if family == 4 else "::/0") if row["dst"] == "default" else row["dst"])
        require(route.version == family, row)
        require("dev" not in row or row["dev"] in links, row)
        if "flags" in row:
            flags(row["flags"])
        if "metric" in row:
            integer(row["metric"])
        for key in ("gateway", "prefsrc"):
            if key in row:
                endpoint = span(row[key])
                require(endpoint[0] == family, row)
                allocations.append(endpoint)
        if "src" in row:
            require(type(row["src"]) is str, row)
            source = ipaddress.ip_network(row["src"])
            require(source.version == family, row)
            allocations.append(interval(source))
        ordinary = (family == 4 and route.prefixlen == 0 and actual_table == "main"
                    and route_type == "unicast" and "dev" in row and "gateway" in row
                    and not row.get("flags") and "src" not in row
                    and row.get("scope", "global") == "global"
                    and row.get("protocol", "boot") in {"boot", "static", "dhcp", "kernel", "ra"}
                    and row.keys() <= {"dst", "table", "type", "dev", "gateway", "metric",
                                       "protocol", "scope", "flags", "prefsrc"})
        if not ordinary:
            allocations.append(interval(route))
        normalized = dict(row, dst=str(route), table=actual_table, type=route_type,
                          ordinary_ipv4_default=ordinary)
        if "flags" in row:
            normalized["flags"] = flags(row["flags"])
        result.append(normalized)
    return sorted(result, key=canonical), allocations


def parse_rules(rows):
    records = []
    for row in capped(rows, 128):
        fields(row, "protocol", "priority src table")
        priority = integer(row["priority"])
        expected = {0: "local", 32766: "main", 32767: "default"}
        actual_table = table(row["table"], row)
        require(row["src"] == "all" and expected.get(priority) == actual_table, row)
        records.append(dict(row, table=actual_table))
    require(len({row["priority"] for row in records}) == len(records), "duplicate rule priority")
    return sorted(records, key=canonical)


def parse_bridge(rows, links):
    result = {}
    for row in capped(rows, 256):
        fields(row, "flags state priority cost hairpin guard root_block fastleave learning "
                    "flood mcast_flood bcast_flood locked isolated mcast_router neigh_suppress "
                    "vlan_tunnel group_fwd_mask backup_port", "ifname ifindex master")
        iface = row["ifname"]
        index = integer(row["ifindex"], 1)
        require(iface in links and iface not in result and row["master"] in links and
                links[iface].get("master") == row["master"] and
                links[iface]["ifindex"] == index, row)
        result[iface] = dict(row, flags=flags(row["flags"])) if "flags" in row else row
    require(result.keys() == {k for k, v in links.items() if "master" in v},
            "incomplete bridge membership")
    return result
