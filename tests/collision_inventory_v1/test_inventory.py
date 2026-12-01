"""Closed deterministic transcript campaign. No live data or device access."""

import base64
import hashlib
import json
import runpy
import socket
import subprocess
import unittest
from unittest.mock import patch

from evidence_first_soc.collision_inventory_v1 import controller as c
from evidence_first_soc.collision_inventory_v1 import parsers as p
from evidence_first_soc.collision_inventory_v1 import selection as s

NETWORK_UUID = "00000000-0000-4000-8000-000000000001"
FRESH_UUID = "00000000-0000-4000-8000-000000000002"


def raw(value):
    return json.dumps(value).encode()


def put(transcripts, key, value, passes=(1, 2), **kwargs):
    for number in passes:
        transcripts[number, key] = c.Transcript(value, **kwargs)


def fixtures():
    result = {}
    put(result, "uri", b"qemu:///system\n")
    put(result, "networks", b"")
    put(result, "domain_names", "".join(f"{n}\n" for n, _ in c.DOMAINS.values()).encode())
    put(result, "domain_uuids", "".join(f"{i}\n" for i in c.DOMAINS).encode())
    for index, (identity, (name, mac)) in enumerate(c.DOMAINS.items()):
        active = index == 0
        put(result, f"domain/info/{identity}",
            (f"Id: {'3' if active else '-'}\nName: {name}\nUUID: {identity}\n"
             f"State: {'running' if active else 'shut off'}\nPersistent: yes\nAutostart: disable\n"
             "CPU time: 42.0s\n").encode())
        xml = (f'<domain type="kvm"><name>{name}</name><uuid>{identity}</uuid>'
               '<devices><disk type="file"><source file="/synthetic/opaque.img"/></disk>'
               f'<interface type="user"><mac address="{mac}"/><model type="virtio"/>'
               '<address type="pci" domain="0x0000" bus="0x00" slot="0x03" function="0x0"/>'
               '</interface></devices></domain>').encode()
        put(result, f"domain/persistent/{identity}", xml)
        if active:
            put(result, f"domain/live/{identity}", xml.replace(b'type="kvm"', b'type="kvm" id="3"'))
    put(result, "links", raw([dict(ifindex=1, ifname="fixture0", flags=["UP", "LOWER_UP"])]))
    put(result, "addresses", raw([dict(ifindex=1, ifname="fixture0", addr_info=[])]))
    put(result, "routes4", raw([dict(dst="default", gateway="198.51.100.1", dev="fixture0")]))
    for key in ("routes6", "rules4", "rules6", "bridge"):
        put(result, key, b"[]")
    return result


def network(transcripts, identity=NETWORK_UUID, name="fixture-net", active=True, persistent=True,
            live="", inactive="", bridge="fixturebr"):
    prior = transcripts[1, "networks"].stdout
    put(transcripts, "networks", prior + identity.encode() + b"\n")
    put(transcripts, f"network/info/{identity}",
        (f"Name: {name}\nUUID: {identity}\nActive: {'yes' if active else 'no'}\n"
         f"Persistent: {'yes' if persistent else 'no'}\nAutostart: no\nBridge: {bridge}\n").encode())
    for view, body, applicable in (("live", live, active), ("persistent", inactive, persistent)):
        if applicable:
            xml = (f'<network><name>{name}</name><uuid>{identity}</uuid>'
                   f'<bridge name="{bridge}"/>{body}</network>').encode()
            put(transcripts, f"network/{view}/{identity}", xml)


class InventoryTests(unittest.TestCase):
    def campaign(self, transcripts=None, **kwargs):
        return c._collect_fixture(c._FixtureTransport(fixtures() if transcripts is None else
                                                      transcripts, **kwargs))

    def selected(self, snapshot, network_uuid=NETWORK_UUID, fresh_uuid=FRESH_UUID, **kwargs):
        return s.select(snapshot, network_uuid, fresh_uuid, **{
            "now": snapshot.finished, "clock_context": snapshot.clock_context, **kwargs})

    def test_default_and_sensor_planning(self):
        snapshot = self.campaign()
        self.assertEqual(snapshot.status, s.STABLE, snapshot.error)
        self.assertEqual(snapshot.sensor["scope"], "RETAINED_REFERENCE_ONLY")
        result = self.selected(snapshot)
        self.assertEqual(result["selected"]["index"], 1)
        self.assertEqual(result["selected"]["host_ipv4"], "10.203.16.1")
        self.assertEqual(result["selected"]["attacker_ipv4"], "10.203.16.10")
        self.assertEqual(result["selected"]["fresh_target_ipv4"], "10.203.16.20")
        self.assertIsNone(result["actual_capture_interface"])
        self.assertIsNone(result["current_sensor_configuration"])
        self.assertEqual(result["capture_point_requirement"], "FUTURE_FRESH_TARGET_TAP")
        self.assertEqual(result["packet_visibility"], "NOT_ESTABLISHED")

    def test_same_index_routes_and_pool_exhaustion(self):
        for route, index in [("10.203.16.0/23", 3), ("10.203.16.128/25", 2),
                             ("10.203.16.1", 2), ("10.0.0.0/8", 9)]:
            with self.subTest(route=route):
                records = fixtures()
                put(records, "routes4", raw([dict(dst=route, table="local", type="blackhole")]))
                result = self.selected(self.campaign(records))["selected"]
                self.assertEqual((result["index"], result["network_name"], result["bridge"]),
                                 (index, f"efslab{index:02d}", f"virbrefs{index:02d}"))
        records = fixtures()
        put(records, "routes4", raw([dict(dst="default", table="local", type="unreachable")]))
        self.assertEqual(self.selected(self.campaign(records))["status"], "POOL_EXHAUSTED")

    def test_network_name_bridge_and_dual_stack(self):
        records = fixtures()
        network(records, "00000000-0000-4000-8000-000000000003", "efslab01",
                live='<ip family="ipv6" address="2001:db8::1" prefix="64"/>')
        put(records, "links", raw([dict(ifindex=1, ifname="fixture0"),
                                  dict(ifindex=2, ifname="virbrefs02")]))
        put(records, "addresses", raw([dict(ifindex=1, ifname="fixture0", addr_info=[]),
                                      dict(ifindex=2, ifname="virbrefs02", addr_info=[])]))
        put(records, "routes6", raw([dict(dst="2001:db8:1::/64", dev="fixture0")]))
        snapshot = self.campaign(records)
        result = self.selected(snapshot)
        self.assertEqual(result["selected"]["index"], 3)
        self.assertEqual(result["candidates"][0]["rejection_reasons"], ["NETWORK_NAME_COLLISION"])
        self.assertEqual(result["candidates"][1]["rejection_reasons"], ["BRIDGE_NAME_COLLISION"])
        self.assertTrue(any(row[0] == 6 for row in snapshot.passes[0]["allocations"]))

    def test_uuid_and_catalogue_collisions(self):
        records = fixtures()
        network(records)
        put(records, "domain_names", records[1, "domain_names"].stdout + s.FRESH_NAME.encode() + b"\n")
        put(records, "domain_uuids", records[1, "domain_uuids"].stdout + FRESH_UUID.encode() + b"\n")
        snapshot = self.campaign(records)
        self.assertEqual(snapshot.status, s.STABLE, snapshot.error)
        self.assertIsNone(self.selected(snapshot)["selected"])
        self.assertEqual(self.selected(snapshot)["candidates"][0]["rejection_reasons"],
                         ["NETWORK_UUID_COLLISION", "FRESH_DOMAIN_UUID_COLLISION",
                          "FRESH_DOMAIN_NAME_COLLISION"])
        for a, b in [(None, FRESH_UUID), (NETWORK_UUID, None)]:
            self.assertEqual(self.selected(snapshot, a, b)["status"], "SELECTION_INPUT_REQUIRED")
        for a, b in [(NETWORK_UUID, NETWORK_UUID), ("malformed", FRESH_UUID)]:
            self.assertEqual(self.selected(snapshot, a, b)["status"], "SELECTION_INPUT_REFUSED")
        for key, addition in [("domain_names", b"extra\n"), ("domain_uuids", FRESH_UUID.encode()+b"\n")]:
            bad = fixtures()
            put(bad, key, records[1, key].stdout + addition)
            self.assertEqual(self.campaign(bad).status, "INCOMPLETE")
        bad = fixtures()
        put(bad, "domain_names", b"")
        self.assertEqual(self.campaign(bad).status, "INCOMPLETE")

    def test_network_views_union_and_identity(self):
        other = "00000000-0000-4000-8000-000000000003"
        selected = "00000000-0000-4000-8000-000000000004"
        records = fixtures()
        network(records, live='<ip address="192.0.2.1" prefix="24"><dhcp>'
                '<range start="10.203.16.10" end="10.203.16.20"/></dhcp></ip>',
                inactive='<ip address="192.0.2.1" prefix="24"><dhcp>'
                '<host mac="02:00:00:00:00:01" ip="10.203.17.20"/></dhcp></ip>')
        network(records, other, "offline", active=False, inactive='<ip address="10.203.18.1" prefix="24"/>')
        network(records, selected, "transient", persistent=False,
                live='<ip address="10.203.19.1" prefix="24"/>')
        snapshot = self.campaign(records)
        self.assertEqual(snapshot.status, s.STABLE, snapshot.error)
        self.assertEqual(self.selected(snapshot, "00000000-0000-4000-8000-000000000005")["selected"]["index"], 5)
        states = {r["id"]: r["state"] for r in snapshot.receipts if r["pass"] == 1}
        self.assertEqual(states[f"network/live/{other}"], "NOT_APPLICABLE")
        self.assertEqual(states[f"network/persistent/{selected}"], "NOT_APPLICABLE")
        key = f"network/persistent/{NETWORK_UUID}"
        missing = dict(records)
        del missing[1, key]
        self.assertEqual(self.campaign(missing).status, "INCOMPLETE")
        put(records, key, records[1, key].stdout.replace(b"fixture-net", b"wrong"))
        self.assertIn("identity", self.campaign(records).error)

    def test_nic_identity_and_state(self):
        records = fixtures()
        snapshot = self.campaign(records)
        ids = list(c.DOMAINS)
        self.assertEqual(snapshot.passes[0][f"domain/info/{ids[0]}"]["State"], "running")
        self.assertEqual(snapshot.passes[0][f"domain/info/{ids[1]}"]["State"], "shut off")
        key = f"domain/persistent/{ids[1]}"
        malformed = records[1, key].stdout.replace(b"52:54:00:ef:50:01", b"52:54:00:ef:50:02")
        put(records, key, malformed)
        self.assertIn("MAC mismatch", self.campaign(records).error)

    def test_stable_order_counters_and_relevant_drift(self):
        records = fixtures()
        put(records, "links", raw([dict(ifindex=1, ifname="fixture0", flags=["LOWER_UP", "UP"],
                                         carrier_changes=23)]), (2,))
        put(records, "domain_names", b"\n".join(reversed(records[1, "domain_names"].stdout.splitlines())), (2,))
        self.assertEqual(self.campaign(records).status, s.STABLE)
        first_id = next(iter(c.DOMAINS))
        for key, transform in {
            "routes4": lambda _: raw([dict(dst="10.203.16.0/24")]),
            "addresses": lambda _: raw([dict(ifindex=1, ifname="fixture0",
                                    addr_info=[dict(family="inet", local="192.0.2.1", prefixlen=24)])]),
            f"domain/info/{first_id}": lambda b: b.replace(b"running", b"paused"),
            f"domain/live/{first_id}": lambda b: b.replace(b"virtio", b"e1000"),
        }.items():
            with self.subTest(key=key):
                modified = dict(records)
                put(modified, key, transform(records[1, key].stdout), (2,))
                snapshot = self.campaign(modified)
                self.assertIn("relevant drift", snapshot.error)
                self.assertEqual(len(snapshot.passes), 2)
                self.assertEqual({r["pass"] for r in snapshot.receipts}, {1, 2})
        for number, master in ((1, "br0"), (2, "br1")):
            bridge_rows = [dict(ifindex=2, ifname="br0", linkinfo=dict(info_kind="bridge")),
                           dict(ifindex=3, ifname="br1", linkinfo=dict(info_kind="bridge"))]
            put(records, "links", raw([dict(ifindex=1, ifname="fixture0", master=master)]
                                      + bridge_rows), (number,))
            put(records, "addresses", raw([dict(ifindex=row["ifindex"], ifname=row["ifname"], addr_info=[])
                                           for row in bridge_rows]
                                          + [dict(ifindex=1, ifname="fixture0", addr_info=[])]), (number,))
            put(records, "bridge", raw([dict(ifindex=1, ifname="fixture0", master=master)]), (number,))
        self.assertIn("relevant drift", self.campaign(records).error)

    def test_unsupported_routes_rules_and_schema(self):
        for key, record in [
            ("routes4", dict(dst="10.203.16.1/24")),
            ("routes4", dict(dst="default", table=42)),
            ("routes4", dict(dst="default", nhid=3)),
            ("routes4", dict(dst="default", nexthops=[{}])),
            ("links", dict(ifindex=1, ifname="vrf0", linkinfo=dict(info_kind="vrf"))),
            ("rules4", dict(priority=10, src="all", table="main", fwmark=1)),
        ]:
            with self.subTest(key=key, record=record):
                records = fixtures()
                put(records, key, raw([record]))
                self.assertEqual(self.campaign(records).status, "INCOMPLETE")
        for malformed in (b'[{"ifindex":1,"ifindex":2}]', b'[{"ifindex":1.0}]',
                          b'[{"ifindex":NaN}]', b'\xff', b'[{"a":"\\ud800"}]'):
            with self.assertRaises((ValueError, UnicodeError)):
                p.json_rows(malformed)
        for malformed in (b'<!DOCTYPE network><network/>', b'<network>&external;</network>',
                          b'<network><unclosed></network>'):
            with self.assertRaises((ValueError, c.ParseError)):
                p.xml(malformed, "network")

    def test_deadlines_final_observation_and_persistence(self):
        for options, expected in [
            (dict(stderr=b"warn"), "exit failure"), (dict(returncode=1), "exit failure"),
            (dict(returncode=-15), "exit failure"),
            (dict(delay=5), "timeout"), (dict(delay=None, termination_delay=None), "unknown"),
            (dict(completion_known=False), "unknown"),
        ]:
            with self.subTest(options=options):
                records = fixtures()
                put(records, "bridge", b"[]", (2,), **options)
                snapshot = self.campaign(records)
                self.assertEqual(snapshot.status, "INCOMPLETE")
                self.assertIn(expected, snapshot.error)
                self.assertEqual(len(snapshot.passes), 2)
                self.assertIsNone(self.selected(snapshot)["selected"])
        for options, expected in [(dict(persistence_failure="write"), "write failed"),
                                  (dict(persistence_failure="readback"), "readback"),
                                  (dict(persistence_delay=None), "persistence completion"),
                                  (dict(finalization_delay=None), "finalization completion"),
                                  (dict(clock_context=None), "clock context")]:
            snapshot = self.campaign(**options)
            self.assertIn(expected, snapshot.error)
            self.assertLessEqual(snapshot.finished, 120)
        slow = {key: c.Transcript(reply.stdout, delay=3.75)
                for key, reply in fixtures().items()}
        snapshot = self.campaign(slow)
        self.assertIn("deadline", snapshot.error)
        self.assertLessEqual(snapshot.finished, 120)
        snapshot = self.campaign()
        for now, context in [(-1, snapshot.clock_context), (301, snapshot.clock_context), (0, None)]:
            self.assertEqual(self.selected(snapshot, now=now, clock_context=context)["status"],
                             "SNAPSHOT_AGE_UNCERTAIN_OR_EXPIRED")
        self.assertEqual(self.selected(snapshot, now=300)["status"], "PROSPECTIVE_SELECTION")

    def test_response_byte_limits_and_truncation(self):
        for key, limit in [("bridge", c.RESPONSE_BYTES),
                           (f"domain/live/{next(iter(c.DOMAINS))}", c.XML_BYTES)]:
            for extra in (0, 1):
                records = fixtures()
                baseline = records[1, key].stdout
                put(records, key, baseline + b" " * (limit + extra - len(baseline)))
                snapshot = self.campaign(records)
                self.assertEqual(snapshot.status, s.STABLE if extra == 0 else "INCOMPLETE",
                                 snapshot.error)
                receipt = next(r for r in snapshot.receipts if r["pass"] == 1 and r["id"] == key)
                self.assertEqual(receipt["stdout"]["bytes"], limit)
                self.assertEqual(receipt["stdout"]["original_bytes"], limit + extra)
                self.assertEqual(receipt["stdout"]["complete"], extra == 0)
                self.assertEqual(receipt["stdout"]["persistence"]["status"], "VERIFIED")
        records = fixtures()
        put(records, "bridge", b"[]", stderr=b" " * c.RESPONSE_BYTES)
        self.assertIn("truncated", self.campaign(records).error)

    def test_aggregate_shared_across_passes(self):
        records = fixtures()
        for index in range(16):
            network(records, f"00000000-0000-4000-8000-{index+10:012d}", f"network{index}",
                    bridge=f"bridge{index}")
        eligible = [k for n, k in records if n == 1 and any(
            marker in k for marker in ("/info/", "/live/", "/persistent/"))]
        def padded(target):
            result = dict(records)
            remaining = target - sum(len(r.stdout) for r in result.values())
            for number in (1, 2):
                for key in eligible:
                    value = result[number, key].stdout
                    limit = c.RESPONSE_BYTES if "/info/" in key else c.XML_BYTES
                    addition = min(remaining, limit - len(value))
                    if "/info/" in key:
                        padded_rows = []
                        for line in value.splitlines():
                            amount = min(remaining, 4096 - len(line))
                            padded_rows.append(line + b" " * amount)
                            remaining -= amount
                        put(result, key, b"\n".join(padded_rows) + b"\n", (number,))
                    else:
                        put(result, key, value + b" " * addition, (number,))
                        remaining -= addition
            for number in (1, 2):
                for key in c.HOST:
                    value = result[number, key].stdout
                    addition = min(remaining, c.RESPONSE_BYTES - len(value))
                    put(result, key, value + b" " * addition, (number,))
                    remaining -= addition
            self.assertEqual(remaining, 0)
            return result
        for extra in (0, 1):
            snapshot = self.campaign(padded(c.TOTAL_BYTES + extra))
            self.assertEqual(snapshot.captured_bytes, c.TOTAL_BYTES)
            self.assertEqual(snapshot.status, s.STABLE if extra == 0 else "INCOMPLETE", snapshot.error)

    def test_count_and_parser_budgets(self):
        for maximum in (16, 32, 64, 2, 4, 128, 512, 2048, 256, 65, 130):
            self.assertEqual(len(p.capped([None] * maximum, maximum)), maximum)
            with self.assertRaises(ValueError):
                p.capped([None] * (maximum + 1), maximum)
        for limit, width in ((16, 16), (64, 64)):
            catalogue = "\n".join(f"fixture{i}" for i in range(width)).encode()
            self.assertEqual(len(p.catalogue(catalogue, p.name, limit)), limit)
            with self.assertRaises(ValueError):
                p.catalogue(catalogue + b"\nextra", p.name, limit)
        records = fixtures()
        for index in range(16):
            network(records, f"00000000-0000-4000-8000-{index+10:012d}", f"n{index}")
        second = list(c.DOMAINS)[1]
        for number in (1, 2):
            key = f"domain/info/{second}"
            old = records[number, key].stdout
            put(records, key, old.replace(b"Id: -", b"Id: 4").replace(b"shut off", b"running"), (number,))
            put(records, f"domain/live/{second}", records[number, f"domain/persistent/{second}"].stdout,
                (number,))
        snapshot = self.campaign(records)
        self.assertEqual(snapshot.status, s.STABLE, snapshot.error)
        self.assertEqual([d["program_count"] for d in snapshot.passes], [65, 65])
        for number in (1, 2):
            issued = [r["id"].split("/")[:2] for r in snapshot.receipts
                      if r["pass"] == number and r["state"] == "COMPLETED"]
            for kind, limit in (("network", 16), ("domain", 2)):
                for view in ("info", "live", "persistent"):
                    self.assertEqual(issued.count([kind, view]), limit)
        network(records, NETWORK_UUID, "overflow")
        refused = self.campaign(records)
        self.assertIn("catalogue ceiling", refused.error)
        self.assertFalse(any(r["id"].startswith("network/") for r in refused.receipts))
        base_links = [dict(ifindex=i+1, ifname=f"fixture{i}") for i in range(128)]
        links = p.parse_links(base_links)
        with self.assertRaises(ValueError):
            p.parse_links(base_links + [dict(ifindex=129, ifname="overflow")])
        addresses = [dict(row, addr_info=[dict(family="inet", local=f"198.51.100.{i}", prefixlen=32)
                                         for i in range(1, 5)]) for row in base_links]
        self.assertEqual(len(p.parse_addresses(addresses, links)[1]), 512)
        addresses[0]["addr_info"].append(dict(family="inet", local="192.0.2.1", prefixlen=32))
        with self.assertRaises(ValueError):
            p.parse_addresses(addresses, links)
        self.assertEqual(len(p.parse_routes([{"dst": "192.0.2.1"}] * 2048, 4, links)[0]), 2048)
        with self.assertRaises(ValueError):
            p.parse_routes([{"dst": "192.0.2.1"}] * 2049, 4, links)
        for count in (4095, 4096):
            xml = b"<network>" + b"<x/>" * count + b"</network>"
            if count == 4095:
                p.xml(xml, "network")
            else:
                with self.assertRaises(ValueError):
                    p.xml(xml, "network")
        with self.assertRaises(ValueError):
            p.xml(b"<network>" + b"<x>" * 32 + b"</x>" * 32 + b"</network>", "network")
        with self.assertRaises(ValueError):
            p.json_rows(raw([{"a": "x" * 4097}]))

    def test_forwarding_address_context_and_nat_occupancy(self):
        existing = "00000000-0000-4000-8000-000000000003"
        address = '<address start="10.203.16.1" end="10.203.16.254"/>'
        records = fixtures()
        body = f'<forward mode="nat"><nat>{address}</nat></forward>'
        network(records, existing, live=body, inactive=body)
        snapshot = self.campaign(records)
        proposal = self.selected(snapshot)
        self.assertEqual(proposal["selected"]["index"], 2)
        self.assertEqual(proposal["candidates"][0]["rejection_reasons"], ["IPV4_INTERVAL_COLLISION"])
        for body in (
            f'<forward mode="nat">{address}</forward>',
            f'<forward mode="route"><nat>{address}</nat></forward>',
            '<forward mode="nat"><nat><address start="10.203.16.1"/></nat></forward>',
            '<forward mode="nat"><nat><address start="10.203.16.1" end="10.203.16.254" '
            'type="pci"/></nat></forward>',
            '<forward mode="hostdev"><address type="pci" domain="0x0000" bus="0x00" '
            'slot="0x03" function="0x0"/></forward>',
        ):
            with self.subTest(body=body):
                records = fixtures()
                network(records, existing, live=body, inactive=body)
                snapshot = self.campaign(records)
                self.assertEqual(snapshot.status, "INCOMPLETE")
                self.assertIsNone(self.selected(snapshot)["selected"])
                refusals = [r["id"] for r in snapshot.receipts if r["parser"] == "REFUSED"]
                self.assertEqual(refusals, [f"network/live/{existing}"])

    def test_interface_relationship_indices(self):
        links = p.parse_links(p.json_rows(raw([
            dict(ifindex=1, ifname="fixture0", master="fixturebr"),
            dict(ifindex=2, ifname="fixturebr", linkinfo={"info_kind": "bridge"}),
        ])))
        member = dict(ifindex=1, ifname="fixture0", master="fixturebr")
        addresses = [dict(member, addr_info=[]),
                     dict(ifindex=2, ifname="fixturebr", addr_info=[])]
        ports = [dict(member, hairpin=True)]
        self.assertEqual(set(p.parse_addresses(p.json_rows(raw(addresses)), links)[0]), set(links))
        self.assertIs(p.parse_bridge(p.json_rows(raw(ports)), links)["fixture0"]["hairpin"], True)
        for parser, rows in ((p.parse_addresses, addresses), (p.parse_bridge, ports)):
            for invalid in (True, 0, 2**32):
                with self.subTest(parser=parser.__name__, index=invalid):
                    modified = [dict(rows[0], ifindex=invalid), *rows[1:]]
                    with self.assertRaisesRegex(ValueError, "invalid integer"):
                        parser(p.json_rows(raw(modified)), links)

    def test_json_escaped_nul_in_nested_keys_and_values(self):
        for payload, valid in (({"a": "value"}, True), ({"a": "v\x00"}, False),
                               ({"a\x00": "value"}, False)):
            with self.subTest(payload=payload):
                records = fixtures()
                put(records, "links", raw([dict(ifindex=1, ifname="fixture0",
                                               linkinfo={"info_data": payload})]))
                snapshot = self.campaign(records)
                if valid:
                    self.assertEqual(snapshot.status, s.STABLE, snapshot.error)
                else:
                    self.assertEqual(snapshot.error, "invalid JSON string")
                    self.assertIsNone(self.selected(snapshot)["selected"])

    def test_selected_domain_network_reconciliation(self):
        identity = next(iter(c.DOMAINS))
        views = ("live", "persistent")

        def sources(records, source, passes=(1, 2), applicable=views):
            for number in passes:
                for view in applicable:
                    key = f"domain/{view}/{identity}"
                    xml = records[number, key].stdout.replace(
                        b'<interface type="user">',
                        f'<interface type="network"><source network="{source}"/>'.encode())
                    put(records, key, xml, (number,))

        def catalogued():
            records = fixtures()
            network(records, "00000000-0000-4000-8000-000000000003", name="fixture-net")
            network(records, "00000000-0000-4000-8000-000000000004", name="other-net")
            return records

        records = catalogued()
        sources(records, "fixture-net")
        snapshot = self.campaign(records)
        self.assertEqual(snapshot.status, s.STABLE, snapshot.error)
        self.assertEqual(self.selected(snapshot)["selected"]["index"], 1)
        for data in snapshot.passes:
            for view in views:
                self.assertEqual(data[f"domain/{view}/{identity}"]["source_networks"],
                                 [(c.DOMAINS[identity][1], "fixture-net")])

        for passes, applicable in (((1, 2), views), ((2,), views),
                                   ((1, 2), ("live",)), ((1, 2), ("persistent",))):
            with self.subTest(passes=passes, views=applicable):
                records = fixtures()
                sources(records, "efslab01", passes, applicable)
                transport = c._FixtureTransport(records)
                snapshot = c._collect_fixture(transport)
                self.assertIn("unresolved selected-domain source networks", snapshot.error)
                self.assertIsNone(self.selected(snapshot)["selected"])
                self.assertEqual(len(snapshot.passes), passes[0])
                unresolved = snapshot.passes[-1]["unresolved_source_networks"]
                self.assertEqual(unresolved, [
                    {"pass": passes[0], "observation": f"domain/{view}/{identity}",
                     "domain_name": c.DOMAINS[identity][0], "domain_uuid": identity, "view": view,
                     "network_name": "efslab01", "nic_mac": c.DOMAINS[identity][1]}
                    for view in applicable])
                for relation in unresolved:
                    key = (relation["pass"], relation["observation"])
                    self.assertEqual(transport.persisted[(*key, "stdout")], records[key].stdout)

        records = catalogued()
        sources(records, "fixture-net", passes=(1,))
        sources(records, "other-net", passes=(2,))
        snapshot = self.campaign(records)
        self.assertEqual(snapshot.error, "relevant drift between passes")
        self.assertIsNone(self.selected(snapshot)["selected"])

    def test_combined_mixed_family_routes(self):
        for extra in (0, 1):
            with self.subTest(extra=extra):
                records = fixtures()
                put(records, "routes4", raw([dict(dst="192.0.2.1")] * 1024))
                put(records, "routes6", raw([dict(dst="2001:db8::1")] * (1024 + extra)))
                snapshot = self.campaign(records)
                self.assertEqual(len(snapshot.passes[0]["routes4"]), 1024)
                self.assertEqual(len(snapshot.passes[0]["routes6"]), 1024 + extra)
                if extra:
                    self.assertEqual(snapshot.error, "row ceiling 2048")
                    self.assertIsNone(self.selected(snapshot)["selected"])
                else:
                    self.assertEqual(snapshot.status, s.STABLE, snapshot.error)
                    self.assertEqual(self.selected(snapshot)["selected"]["index"], 1)

    def test_standard_policy_rules_reachable_limit(self):
        rules = [dict(priority=priority, src="all", table=table)
                 for priority, table in ((0, 255), (32766, 254), (32767, 253))]
        for extra in (0, 1):
            with self.subTest(extra=extra):
                records = fixtures()
                put(records, "rules4", raw(rules))
                put(records, "rules6", raw(rules + rules[:extra]))
                snapshot = self.campaign(records)
                if extra:
                    self.assertEqual(snapshot.error, "duplicate rule priority")
                    self.assertIsNone(self.selected(snapshot)["selected"])
                else:
                    self.assertEqual(snapshot.status, s.STABLE, snapshot.error)
                    for data in snapshot.passes:
                        for family in ("rules4", "rules6"):
                            self.assertEqual({r["table"] for r in data[family]},
                                             {"local", "main", "default"})
                    self.assertEqual(self.selected(snapshot)["selected"]["index"], 1)

    def test_json_depth_and_node_boundaries(self):
        def nested(count):
            value = 0
            for _ in range(count):
                value = [value]
            return value

        # The root, row, linkinfo and their keys/values account for 12 nodes
        # before the elements of the info_data list.
        for boundary, over in ((nested(13), nested(14)), ([0] * 99988, [0] * 99989)):
            for extra, payload in enumerate((boundary, over)):
                with self.subTest(payload_length=len(payload), extra=extra):
                    records = fixtures()
                    put(records, "links", raw([dict(ifindex=1, ifname="fixture0",
                        linkinfo={"info_kind": "dummy", "info_data": payload})]))
                    snapshot = self.campaign(records)
                    if extra:
                        self.assertEqual(snapshot.error, "JSON structural ceiling")
                    else:
                        self.assertEqual(snapshot.status, s.STABLE, snapshot.error)

    def test_xml_structural_boundaries_in_domain_view(self):
        key = f"domain/live/{next(iter(c.DOMAINS))}"
        for ceiling, make_node in (
            ("depth", lambda extra: b"<x>" * (31 + extra) + b"</x>" * (31 + extra)),
            ("elements", lambda extra: b"<x/>" * (4086 + extra)),
            ("attributes", lambda extra: b"<x " + b" ".join(
                f'a{i}="x"'.encode() for i in range(32 + extra)) + b"/>"),
            ("string", lambda extra: b"<x>" + b"x" * (4096 + extra) + b"</x>"),
        ):
            for extra in (0, 1):
                with self.subTest(ceiling=ceiling, extra=extra):
                    records = fixtures()
                    xml = records[1, key].stdout.replace(b"</domain>", make_node(extra) + b"</domain>")
                    put(records, key, xml)
                    snapshot = self.campaign(records)
                    if extra:
                        self.assertEqual(snapshot.error,
                                         "XML string ceiling" if ceiling == "string" else "XML ceiling")
                    else:
                        self.assertEqual(snapshot.status, s.STABLE, snapshot.error)

    def test_domain_catalogue_controller_boundaries(self):
        subjects = list(c.DOMAINS)
        names = [item[0] for item in c.DOMAINS.values()]
        for overflow in (None, "domain_names", "domain_uuids"):
            with self.subTest(overflow=overflow):
                records = fixtures()
                for key, rows, make in (
                    ("domain_names", names, lambda i: f"fixture{i}"),
                    ("domain_uuids", subjects, lambda i: f"00000000-0000-4000-8000-{i:012d}"),
                ):
                    combined = rows + [make(i) for i in range(62 + (key == overflow))]
                    put(records, key, ("\n".join(combined) + "\n").encode())
                snapshot = self.campaign(records)
                if overflow:
                    self.assertEqual(snapshot.error, "catalogue ceiling")
                else:
                    self.assertEqual(snapshot.status, s.STABLE, snapshot.error)
                    self.assertTrue(all(len(data[key]) == 64 for data in snapshot.passes
                                        for key in ("domain_names", "domain_uuids")))

    def test_bridge_and_address_interface_row_boundaries(self):
        bridge = dict(ifindex=1, ifname="fixturebr", linkinfo={"info_kind": "bridge"})
        members = [dict(ifindex=i, ifname=f"fixture{i}", master="fixturebr")
                   for i in range(2, 129)]
        links = p.parse_links([bridge, *members])
        self.assertEqual(len(p.parse_bridge(members, links)), 127)
        with self.assertRaises(ValueError):
            p.parse_bridge([*members, dict(ifindex=129, ifname="absent", master="fixturebr")],
                           links)
        # A synthetic cyclic link graph can reach the parser's structural
        # limit: all 128 links have a master. This is only a row-boundary fixture.
        cycle = [
            dict(ifindex=i, ifname=f"b{i}", master=f"b{i % 128 + 1}",
                 linkinfo={"info_kind": "bridge"})
            for i in range(1, 129)
        ]
        cycle_links = p.parse_links(cycle)
        cycle_ports = [{k: v for k, v in row.items() if k != "linkinfo"} for row in cycle]
        self.assertEqual(len(p.parse_bridge(cycle_ports, cycle_links)), 128)
        with self.assertRaises(ValueError):
            p.parse_bridge([*cycle_ports, cycle_ports[0]], cycle_links)
        addresses = [dict(ifindex=r["ifindex"], ifname=r["ifname"], addr_info=[])
                     for r in links.values()]
        self.assertEqual(len(p.parse_addresses(addresses, links)[0]), 128)
        with self.assertRaisesRegex(ValueError, "row ceiling 128"):
            p.parse_addresses([*addresses, dict(ifindex=129, ifname="absent", addr_info=[])],
                              links)

    def test_string_and_integer_parser_boundaries(self):
        identity = next(iter(c.DOMAINS))
        key = f"domain/info/{identity}"
        for extra in (0, 1):
            with self.subTest(extra=extra):
                records = fixtures()
                put(records, key, records[1, key].stdout + b"Messages:" + b"x" * (4096 + extra) + b"\n")
                snapshot = self.campaign(records)
                if extra:
                    self.assertEqual(snapshot.error, "malformed info row")
                else:
                    self.assertEqual(snapshot.status, s.STABLE, snapshot.error)

                records = fixtures()
                payload = {"text": "a" * (4096 + extra), "limits": [-(2**63), 2**64 - 1]}
                put(records, "links", raw([dict(ifindex=1, ifname="fixture0",
                                               linkinfo={"info_data": payload})]))
                snapshot = self.campaign(records)
                if extra:
                    self.assertEqual(snapshot.error, "invalid JSON string")
                else:
                    self.assertEqual(snapshot.status, s.STABLE, snapshot.error)
        for number in (-2**63 - 1, 2**64):
            with self.assertRaisesRegex(ValueError, "JSON integer ceiling"):
                p.json_rows(raw([{"integer": number}]))
        self.assertEqual(p.name("x" * 128), "x" * 128)
        with self.assertRaises(ValueError):
            p.name("x" * 129)

    def test_synthetic_time_boundaries(self):
        for delay in (4, 4.001):
            records = fixtures()
            put(records, "uri", records[1, "uri"].stdout, (1,), delay=delay)
            snapshot = self.campaign(records)
            self.assertEqual(snapshot.status, s.STABLE if delay == 4 else "INCOMPLETE")
        for termination in (1, 1.001):
            records = fixtures()
            put(records, "uri", b"", (1,), delay=None, termination_delay=termination)
            snapshot = self.campaign(records)
            receipt = next(r for r in snapshot.receipts if r["pass"] == 1 and r["id"] == "uri")
            self.assertEqual(receipt["elapsed"], 5)
            self.assertEqual(receipt["state"],
                             "COMPLETED" if termination == 1 else "COMPLETION_UNKNOWN")
            self.assertIsNone(self.selected(snapshot)["selected"])
        records = {key: c.Transcript(reply.stdout, delay=3.625)
                   for key, reply in fixtures().items()}
        # 32 observations use 116 seconds, but the last observation also needs
        # termination headroom. Put that final second into synthetic finalization.
        key = (2, "bridge")
        records[key] = c.Transcript(records[key].stdout, delay=2.625)
        for finalization in (5, 5.001):
            snapshot = self.campaign(records, finalization_delay=finalization)
            self.assertEqual(snapshot.finished, 120)
            self.assertEqual(snapshot.status, s.STABLE if finalization == 5 else "INCOMPLETE")

    def test_sensor_future_fixture_binding(self):
        path = "/synthetic/fixture.conf"
        body = b"# inert synthetic configuration\n"
        binding = c.SensorView(path, hashlib.sha256(body).hexdigest())
        records = fixtures()
        put(records, "sensor", body)
        self.assertIn("not admitted", c._collect_fixture(c._FixtureTransport(records), binding).error)
        snapshot = c._campaign(c._FixtureTransport(records), binding, (binding,))
        self.assertEqual(snapshot.status, s.STABLE, snapshot.error)
        for value in (body + b"changed", b"x" * (c.XML_BYTES + 1)):
            modified = dict(records)
            put(modified, "sensor", value, (2,))
            self.assertEqual(c._campaign(c._FixtureTransport(modified), binding, (binding,)).status,
                             "INCOMPLETE")
        maximum = b"x" * c.XML_BYTES
        maximum_binding = c.SensorView(path, hashlib.sha256(maximum).hexdigest())
        maximal = dict(records)
        put(maximal, "sensor", maximum)
        self.assertEqual(c._campaign(c._FixtureTransport(maximal), maximum_binding,
                                     (maximum_binding,)).status, s.STABLE)
        del records[2, "sensor"]
        self.assertIn("no complete fixture", c._campaign(c._FixtureTransport(records), binding,
                                                        (binding,)).error)

    def test_public_and_template_guards(self):
        attempts = ("/usr/bin/virsh", "/usr/bin/ip", "/usr/bin/bridge", "socket", "sudo", "shell",
                    "package-manager", "EFS", "vm-mutation", "network-mutation", "provider")
        with patch.object(subprocess, "Popen") as process, patch.object(socket, "socket") as sockets:
            for attempt in attempts:
                with self.assertRaises(PermissionError):
                    c.collect(attempt, enabled=True)
                with self.assertRaises((KeyError, ValueError)):
                    c.argv_for(attempt)
            with self.assertRaises(PermissionError):
                runpy.run_module("evidence_first_soc.collision_inventory_v1", run_name="__main__")
            with self.assertRaises(PermissionError):
                c._collect_fixture(object())
            process.assert_not_called()
            sockets.assert_not_called()
        self.assertEqual(set(c.ENVIRONMENT), {"LC_ALL", "LANG"})
        print(json.dumps({"guard_measurement": {"public_denials": len(attempts),
              "template_denials": len(attempts), "module_denials": 1,
              "transport_denials": 1, "patched_Popen_calls": process.call_count,
              "patched_socket_calls": sockets.call_count}}))

    def test_sample_evidence(self):
        transport = c._FixtureTransport(fixtures())
        snapshot = c._collect_fixture(transport)
        self.assertEqual(snapshot.status, s.STABLE, snapshot.error)
        streams = []
        for receipt in snapshot.receipts:
            if receipt["state"] != "COMPLETED":
                continue
            for label in ("stdout", "stderr"):
                key = (receipt["pass"], receipt["id"], label)
                data = transport.persisted[key]
                self.assertEqual(hashlib.sha256(data).hexdigest(), receipt[label]["sha256"])
                streams.append({"pass": key[0], "id": key[1], "stream": label,
                                "base64": base64.b64encode(data).decode("ascii")})
        print(json.dumps({"sample_fixture_evidence": {"receipts": snapshot.receipts,
                          "streams": streams, "normalized_passes": snapshot.passes,
                          "proposal": self.selected(snapshot)}}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
