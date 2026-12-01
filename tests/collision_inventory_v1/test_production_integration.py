"""Production-shaped admission and launch, using only isolated recordings."""

import json
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from functools import partial
from pathlib import Path
from unittest.mock import Mock, patch

from evidence_first_soc.collision_inventory_v1 import _admission as a
from evidence_first_soc.collision_inventory_v1 import _backend as b
from evidence_first_soc.collision_inventory_v1 import _production_admission as p
from evidence_first_soc.collision_inventory_v1 import _single_use_wrapper as w
from evidence_first_soc.collision_inventory_v1 import _wrapper_contracts as c
from evidence_first_soc.collision_inventory_v1 import controller as ctl
from test_inventory import fixtures, network

DIGEST = "a" * 64
WRONG = "b" * 64
UUIDS = ("eab1e6f5-1a92-4d71-8d84-1a4ba9de3b10", "da0fab21-626d-4648-a203-e02a9c1f8920")
DOCS = Path(__file__).resolve().parents[2] / "docs/collision_inventory_v1"


def metadata(path, kind, inode):
    return dict(path=path, type=kind, device=1, inode=inode, uid=10, gid=11,
                mode=0o140700 if kind == "socket" else 0o100555,
                components=DIGEST, acl=DIGEST, custody=DIGEST)


class ProductionIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.parent_path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.parent = os.open(self.parent_path, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.parent)
        st = os.fstat(self.parent)
        manifest = os.environ.get("WRAPPER_TEST_SOURCE_MANIFEST")
        build = c._hash(Path(manifest).read_bytes() if manifest else Path(__file__).read_bytes())
        self.context = c._Context(os.getcwd(), str(self.parent_path), st.st_dev, st.st_ino, DIGEST,
                                  "test monotonic clock", build, tuple(sorted(
                                      (name, c._hash((DOCS / name).read_bytes())) for name in c._POLICIES)))
        self.real_launch = self.enterContext(patch.object(a.subprocess, "Popen",
                                                          side_effect=AssertionError("production Popen")))
        self.fixture_dispatch = self.enterContext(patch.object(
            w._InertDriver, "__call__", autospec=True, side_effect=w._InertDriver.__call__))
        self.socket = self.enterContext(patch.object(socket, "socket", side_effect=AssertionError("socket")))
        self.backend = self.enterContext(patch.object(b, "_collect_private", wraps=b._collect_private))
        self.claim = self.enterContext(patch.object(w, "_claim", wraps=w._claim))
        self.parent_binding = self.enterContext(patch.object(w, "_parent_matches", wraps=w._parent_matches))

    def build(self, *, edit_scope=None, edit_caps=None, edit_auth=None, edit_evidence=None,
              edit_root=None, repin=True, exit_at_end=0):
        ctx = self.context
        now = time.monotonic()
        scope = dict(attempt="once", source=c._LINEAGE, accepted=dict(c._ACCEPTED), build=ctx.build,
                     policies=dict(ctx.policies), cwd=ctx.cwd, parent=ctx.parent, device=ctx.device,
                     inode=ctx.inode, custody=ctx.custody, clock=ctx.clock,
                     issued=now - 1, not_before=now - 1, expires=now + 180)
        if edit_scope:
            edit_scope(scope)
        common = dict(scope=scope, expires=now + 170)
        rows = [dict(common, schema=c._PREFIX + "endpoint/1", uri=a._URI, endpoint_identity="isolated-route",
                     nonactivation="BOUND_LOCAL_READONLY_NONACTIVATING")]
        rows.extend(dict(common, schema=c._PREFIX + "client/1", path=path, identity="isolated:" + path,
                         sha256=DIGEST, version="fixture version", client_schema=a._SCHEMA[path],
                         containment="NO_DESCENDANTS_BOUND_TO_EXACT_CLIENT") for path in a._PROGRAMS)
        if edit_caps:
            edit_caps(rows)
        caps = tuple(map(c._canonical, rows))
        handles = list(map(c._hash, caps))
        request = dict(schema=c._PREFIX + "request/1", domain="PRODUCTION", scope=scope,
                       network_uuid=UUIDS[0], fresh_uuid=UUIDS[1], endpoint=handles[0], clients=handles[1:])
        core = c._hash(c._canonical(request))
        auth = dict(common, schema=c._PREFIX + "authorization/1", core=core)
        if edit_auth:
            edit_auth(auth)
        authorization = c._canonical(auth)
        request["authorization"] = c._hash(authorization)
        raw = c._canonical(request)

        hop = dict(socket=metadata("/isolated/listener.sock", "socket", 1),
                   listener=DIGEST, relationship=DIGEST, active=True)
        expected_facts = [dict(identity="isolated-route", uri=a._URI, access="READ_ONLY", actor=DIGEST,
                               namespace=DIGEST, activation="EXCLUDED", fallback="EXCLUDED",
                               authentication="NONINTERACTIVE_BOUND", hops=[hop], profiles=[])]
        for number, path in enumerate(a._PROGRAMS, 2):
            expected_facts.append(dict(executable=metadata(path, "regular", number), identity="isolated:" + path,
                                       sha256=DIGEST, size=100, version="fixture version", schema=a._SCHEMA[path],
                                       containment="NO_DESCENDANTS_BOUND_TO_EXACT_CLIENT",
                                       templates=p._templates(path), runtime=DIGEST, profiles=[]))
        docs = [dict(schema=p._KIND + "evidence/1", role=role, capability=identity, review=DIGEST,
                     clock=ctx.clock, boot=DIGEST, custody=ctx.custody, expires=now + 160, facts=facts)
                for role, identity, facts in zip(p._ROLES, handles, expected_facts, strict=True)]
        if edit_evidence:
            edit_evidence(docs)
        evidence = tuple(map(c._canonical, docs))
        policies = {name: c._hash((DOCS / name).read_bytes()) for name in (
            "PRODUCTION_INTEGRATION_CONTRACT.json", "PRODUCTION_TRUST_POLICY.json",
            "PRODUCTION_CONTINUITY_POLICY.json")}
        root = dict(schema=p._KIND + "root/1", issuer_role=p._ISSUER, issuer=DIGEST, source_review=DIGEST,
                    capability_review=DIGEST, build=ctx.build, extra_policies=policies, scope=scope,
                    request=c._hash(raw), capabilities=handles, evidence=list(map(c._hash, evidence)),
                    execution=dict(authority=p._AUTHORITY, authorization=c._hash(authorization), core=core))
        pins = p._Pins(c._hash(c._canonical(root)), DIGEST, DIGEST, DIGEST, ctx.build,
                       tuple(sorted(policies.items())))
        if edit_root:
            edit_root(root)
        root_raw = c._canonical(root)
        if repin:
            pins = replace(pins, root_sha256=c._hash(root_raw))
        material = p._Material(root_raw, evidence)

        # Independent simulated current values and fixture streams. The guard
        # receives only exact selectors; its expected metadata stays private.
        live = {}
        for role, row in zip(p._ROLES, docs, strict=True):
            facts = row["facts"]
            live[role, "scope", row["clock"]] = c._canonical(
                {key: row[key] for key in ("clock", "boot", "custody")})
            for profile in facts["profiles"]:
                live[role, "profile", profile["metadata"]["path"]] = c._canonical(profile)
            if role == "endpoint":
                for route in facts["hops"]:
                    live[role, "hop", route["socket"]["path"]] = c._canonical(route)
                live[role, "route", a._URI] = c._canonical(
                    {key: val for key, val in facts.items() if key not in ("hops", "profiles")})
            else:
                live[role, "executable", facts["executable"]["path"]] = c._canonical(
                    {key: val for key, val in facts.items() if key != "profiles"})

        values = fixtures()
        network(values)
        snapshot = ctl._collect_fixture(ctl._FixtureTransport(values))
        batches = ([], [])
        for row in snapshot.receipts:
            if row["state"] == "COMPLETED":
                number, key = row["pass"], row["id"]
                response = values[number, key]
                code = exit_at_end if number == 2 and key == "bridge" else 0
                batches[number - 1].append((key, response.stdout, response.stderr, code))
        fixture_rows = tuple(map(tuple, batches))
        observe = Mock(side_effect=lambda selector, _cutoff: live[selector])
        trust = p._TestTrust(pins, observe, fixture_rows)
        return w._Handle(raw, caps, authorization), replace(ctx, token=p._TestInput(trust, material)), live

    def recordings(self, context):
        admitted = context.token.material._admitted
        return [] if admitted is None else admitted.fixture_issuances

    def assert_no_fixture_issuance(self, context):
        self.assertEqual([], self.recordings(context))
        self.fixture_dispatch.assert_not_called()

    def refused(self, handle, context):
        result = w._execute(handle, context, self.parent)
        self.assertEqual("REQUEST_REFUSED_BEFORE_ISSUANCE", result["campaign"])
        self.assertIsNone(result["qualification"])
        self.assertFalse(result["consumed"])
        self.parent_binding.assert_not_called()
        self.claim.assert_not_called()
        self.backend.assert_not_called()
        self.real_launch.assert_not_called()
        self.socket.assert_not_called()
        self.assertEqual([], list(self.parent_path.iterdir()))

    def admit(self, handle, context):
        return c._receive_wrapper(handle.request, handle.capabilities, handle.authorization, context,
                                  w._Deadline(), False, driver_absent=True).provenance

    def guard_launch(self, provenance, cutoff, driver=None):
        return a._launch(a._request("uri", {}), {}, provenance.binding, provenance.endpoint,
                         provenance.clients, provenance, driver, cutoff)

    def test_admission_is_pure_and_profile_inputs_are_finite(self):
        handle, ctx, _ = self.build()
        with patch.object(os, "open", side_effect=AssertionError("admission performed I/O")), \
                patch.object(Path, "read_bytes", side_effect=AssertionError("admission read a file")):
            provenance = self.admit(handle, ctx)
            a._receive(provenance.binding, provenance.endpoint, provenance.clients, provenance)
        ctx.token.trust.observe.assert_not_called()
        self.socket.assert_not_called()
        self.real_launch.assert_not_called()

        def file(index):
            return dict(metadata=metadata(f"/isolated/profile{index}", "regular", index + 1),
                        size=128, sha256=DIGEST)

        for label, editor in (
            ("shared cap", lambda docs: (
                docs[0]["facts"].update(profiles=[file(i) for i in range(16)]),
                docs[1]["facts"].update(profiles=[file(16)]))),
            ("contradictory shared profile", lambda docs: (
                docs[0]["facts"].update(profiles=[file(0)]),
                docs[1]["facts"].update(profiles=[dict(file(0), sha256=WRONG)]))),
        ):
            with self.subTest(label=label):
                handle, ctx, _ = self.build(edit_evidence=editor)
                self.refused(handle, ctx)

        handle, ctx, live = self.build(edit_evidence=lambda docs: docs[0]["facts"].update(profiles=[file(0)]))
        selector = ("endpoint", "profile", "/isolated/profile0")
        live[selector] = c._canonical(dict(file(0), sha256=WRONG))
        with self.assertRaises(PermissionError):
            self.guard_launch(self.admit(handle, ctx), time.monotonic() + 1)
        self.assert_no_fixture_issuance(ctx)

    def test_no_protected_root_or_nomination(self):
        handle, context, _ = self.build()
        for token in (None, c._TOKEN, context.token.material, context.token.trust.pins,
                      context.token.material.root):
            with self.subTest(nomination=type(token).__name__):
                self.refused(handle, replace(context, token=token))

    def test_distinct_root_and_execution_pins(self):
        mutations = (
            ("issuer_role", lambda root: root.update(issuer_role="untrusted")),
            ("issuer", lambda root: root.update(issuer=WRONG)),
            ("source_review", lambda root: root.update(source_review=WRONG)),
            ("capability_review", lambda root: root.update(capability_review=WRONG)),
            ("build", lambda root: root.update(build=WRONG)),
            ("policy", lambda root: root["extra_policies"].update(PRODUCTION_TRUST_POLICY=WRONG)),
            ("exact policy", lambda root: root["extra_policies"].update({"PRODUCTION_TRUST_POLICY.json": WRONG})),
            ("raw request", lambda root: root.update(request=WRONG)),
            ("capability", lambda root: root["capabilities"].reverse()),
            ("evidence", lambda root: root["evidence"].reverse()),
            ("authorization", lambda root: root["execution"].update(authorization=WRONG)),
            ("core", lambda root: root["execution"].update(core=WRONG)),
            ("authority", lambda root: root["execution"].update(authority="REVIEW_ONLY")),
        )
        for label, edit in mutations:
            with self.subTest(label=label):
                handle, ctx, _ = self.build(edit_root=edit)
                self.refused(handle, ctx)
        handle, ctx, _ = self.build(edit_root=lambda root: root.update(issuer=WRONG), repin=False)
        self.refused(handle, ctx)

    def test_historical_contract_bindings_remain_independent(self):
        for name in c._ACCEPTED:
            with self.subTest(name=name):
                handle, ctx, _ = self.build(edit_scope=lambda scope: scope["accepted"].update({name: WRONG}))
                self.refused(handle, ctx)
        handle, ctx, _ = self.build()
        self.assertNotEqual(c._LINEAGE, ctx.build)
        self.assertTrue(self.admit(handle, ctx).test_only)

    def test_record_families_lifetimes_and_cardinality(self):
        for index in range(5):
            for label, change in (
                ("family", dict(schema=c._PREFIX + "synthetic.endpoint/1")),
                ("role", dict(schema=c._PREFIX + "authorization/1" if index < 4 else c._PREFIX + "client/1")),
                ("clock", None), ("lifetime", dict(expires=0)), ("schema", dict(schema="unknown/2")),
            ):
                with self.subTest(record=index, label=label):
                    def edit(row):
                        if change is None:
                            row["scope"] = dict(row["scope"], clock="other")
                        else:
                            row.update(change)
                    kwargs = (dict(edit_caps=lambda rows: edit(rows[index])) if index < 4
                              else dict(edit_auth=edit))
                    handle, ctx, _ = self.build(**kwargs)
                    self.refused(handle, ctx)
            with self.subTest(missing=index):
                handle, ctx, _ = self.build()
                handle = (replace(handle, capabilities=handle.capabilities[:index] + handle.capabilities[index+1:])
                          if index < 4 else replace(handle, authorization=b""))
                self.refused(handle, ctx)
            with self.subTest(duplicate=index):
                handle, ctx, _ = self.build()
                records = (*handle.capabilities, handle.authorization)
                replaced = records[:index] + (records[(index+1) % 5],) + records[index+1:]
                self.refused(replace(handle, capabilities=replaced[:4], authorization=replaced[4]), ctx)

    def test_detached_evidence_family_scope_and_expiry(self):
        for index in range(4):
            for key, value in (("schema", "other"), ("role", "other"), ("clock", "other"),
                               ("expires", 0), ("custody", WRONG), ("review", WRONG),
                               ("capability", WRONG), ("boot", None)):
                with self.subTest(record=index, key=key):
                    handle, ctx, _ = self.build(edit_evidence=lambda docs: docs[index].update({key: value}))
                    self.refused(handle, ctx)
        handle, ctx, _ = self.build()
        material = ctx.token.material
        for evidence in (material.evidence[:-1], (material.evidence[0],) * 4):
            with self.subTest(evidence_count=len(evidence)):
                self.refused(handle, replace(ctx, token=replace(ctx.token, material=replace(material, evidence=evidence))))

    def test_inactive_or_ambiguous_endpoint_is_refused(self):
        for key, value in (("activation", "UNKNOWN"), ("fallback", "POSSIBLE"), ("access", None),
                           ("authentication", "PROMPT"), ("identity", "different")):
            with self.subTest(key=key):
                handle, ctx, _ = self.build(edit_evidence=lambda docs: docs[0]["facts"].update({key: value}))
                self.refused(handle, ctx)
        handle, ctx, _ = self.build(edit_evidence=lambda docs: docs[0]["facts"]["hops"][0].update(active=False))
        self.refused(handle, ctx)

    def test_client_profile_and_metadata_drift_stops_issuance(self):
        for index, path in enumerate(a._PROGRAMS, 1):
            for field, value in (("path", "/different"), ("type", "symlink"), ("device", 5),
                                 ("inode", 30), ("uid", 33), ("gid", 34), ("mode", 0o100777),
                                 ("custody", WRONG), ("acl", WRONG), ("components", WRONG),
                                 ("sha256", WRONG), ("version", "unexpected"), ("schema", "unexpected"),
                                 ("containment", "unknown"), ("size", 101), ("runtime", WRONG)):
                with self.subTest(program=path, field=field):
                    handle, ctx, live = self.build()
                    key = p._ROLES[index], "executable", path
                    actual = json.loads(live[key])
                    target = actual if field in actual else actual["executable"]
                    target[field] = value
                    live[key] = c._canonical(actual)
                    provenance = self.admit(handle, ctx)
                    request = a._request(("uri", "links", "bridge")[index - 1], {})
                    with self.assertRaises(PermissionError):
                        a._launch(request, {}, provenance.binding, provenance.endpoint, provenance.clients,
                                  provenance, None, time.monotonic() + 1)
                    self.assert_no_fixture_issuance(ctx)

    def test_endpoint_continuity_drift_stops_issuance(self):
        for kind, key, value in (("scope", "boot", WRONG), ("scope", "clock", "other"),
                                 ("route", "activation", "UNKNOWN"), ("route", "fallback", "POSSIBLE"),
                                 ("route", "access", None), ("route", "identity", "other"),
                                 ("hop", "active", False), ("hop", "listener", WRONG),
                                 ("hop", "relationship", WRONG), ("hop", "socket", None)):
            with self.subTest(kind=kind, field=key):
                handle, ctx, live = self.build()
                current_key = next(selector for selector in live if selector[:2] == ("endpoint", kind))
                actual = json.loads(live[current_key])
                actual[key] = value
                live[current_key] = c._canonical(actual)
                provenance = self.admit(handle, ctx)
                with self.assertRaises(PermissionError):
                    self.guard_launch(provenance, time.monotonic() + 1)
                self.assert_no_fixture_issuance(ctx)

    def test_transport_exclusion_and_no_fallback(self):
        handle, ctx, _ = self.build()
        self.refused(replace(handle, driver=w._InertDriver(())), ctx)
        provenance = self.admit(handle, ctx)
        request = a._request("uri", {})
        with self.assertRaises(PermissionError):
            self.guard_launch(provenance, time.monotonic() + 1, lambda _: self.fail("inert driver used"))
        for foreign in (None, a._SYNTHETIC, replace(provenance, test_only=False),
                        replace(provenance, test_only=False, lane=None)):
            with self.subTest(foreign=type(foreign).__name__), self.assertRaises(PermissionError):
                a._launch(request, {}, provenance.binding, provenance.endpoint, provenance.clients,
                          foreign, None, time.monotonic() + 1)
        self.real_launch.assert_not_called()
        self.assert_no_fixture_issuance(ctx)

    def test_callable_and_substitute_fixture_inputs_refuse_without_dispatch(self):
        handle, ctx, _ = self.build()
        dispatch = Mock(side_effect=AssertionError("untrusted dispatch invoked"))

        def forward(*args, **kwargs):
            return dispatch(*args, **kwargs)

        class CallableTransport:
            def __call__(self, *args, **kwargs):
                return dispatch(*args, **kwargs)

        class SubstituteDriver(w._InertDriver):
            __call__ = forward

        class SubstituteRows(tuple):
            __call__ = forward

        with patch.object(w, "_popen_inert", side_effect=AssertionError("inert launch")) as inert:
            for label, value in (
                ("process launch reference", self.real_launch), ("forwarder", forward),
                ("callable object", CallableTransport()), ("partial", partial(dispatch)),
                ("exact driver object", w._InertDriver(ctx.token.trust.fixture_rows)),
                ("driver subclass", SubstituteDriver(ctx.token.trust.fixture_rows)),
                ("tuple subclass", SubstituteRows(ctx.token.trust.fixture_rows)),
                ("alternate dispatch member", {"launch": dispatch}),
                ("nested callback", ((("uri", dispatch, b"", 0),), ())),
            ):
                with self.subTest(transport=label):
                    trust = replace(ctx.token.trust, fixture_rows=value)
                    rejected = replace(ctx, token=replace(ctx.token, trust=trust))
                    self.refused(handle, rejected)
                    self.assert_no_fixture_issuance(rejected)
            inert.assert_not_called()
        dispatch.assert_not_called()
        ctx.token.trust.observe.assert_not_called()
        self.assertIsNone(p._PROTECTED)

    def test_malformed_and_oversized_fixture_inputs_refuse_without_fallback(self):
        handle, ctx, _ = self.build()
        row = ("uri", b"", b"", 0)
        with patch.object(w, "_popen_inert", side_effect=AssertionError("inert launch")) as inert:
            for label, value in (
                ("batch count", ((),)), ("batch size", ((row,) * 66, ())),
                ("duplicate key", ((row, row), ())), ("row length", ((row[:3],), ())),
                ("unsupported key", ((("/usr/bin/virsh", b"", b"", 0),), ())),
                ("key length", ((("x" * 129, b"", b"", 0),), ())),
                ("stream size", ((("uri", b"x" * 32769, b"", 0),), ())),
                ("mutable stream", ((("uri", bytearray(), b"", 0),), ())),
                ("exit code", ((("uri", b"", b"", 256),), ())),
                ("boolean exit code", ((("uri", b"", b"", True),), ())),
            ):
                with self.subTest(fixture=label):
                    trust = replace(ctx.token.trust, fixture_rows=value)
                    rejected = replace(ctx, token=replace(ctx.token, trust=trust))
                    self.refused(handle, rejected)
                    self.assert_no_fixture_issuance(rejected)
            inert.assert_not_called()
        ctx.token.trust.observe.assert_not_called()

    def test_cutoff_required_and_bounded(self):
        handle, ctx, _ = self.build()
        provenance = self.admit(handle, ctx)
        for cutoff in (None, True, 1, float("nan"), float("inf"), -1.0, time.monotonic() + 5,
                       provenance.owner.issue_end):
            with self.subTest(cutoff=cutoff), self.assertRaises(PermissionError):
                self.guard_launch(provenance, cutoff)
        ctx.token.trust.observe.assert_not_called()
        self.assert_no_fixture_issuance(ctx)

    def test_guard_finishing_at_cutoff_cannot_issue(self):
        handle, ctx, _ = self.build()
        provenance = self.admit(handle, ctx)
        cutoff = time.monotonic() + 2
        current = ctx.token.trust.observe.side_effect
        observed_clock = [cutoff - 1]
        def observer(selector, end):
            self.assertEqual(end, cutoff)
            observed_clock[0] = cutoff
            return current(selector, end)
        ctx.token.trust.observe.side_effect = observer
        with patch.object(p.time, "monotonic", side_effect=lambda: observed_clock[0]):
            with self.assertRaises(TimeoutError):
                self.guard_launch(provenance, cutoff)
        self.assert_no_fixture_issuance(ctx)
        self.assertEqual("LATE", ctx.token.material.capture_audit()["records"][0]["state"])

    def test_post_supervisor_release_issues_no_process(self):
        handle, ctx, _ = self.build()
        started = threading.Event()
        release = threading.Event()
        guard_returned = threading.Event()
        original = ctx.token.trust.observe.side_effect
        cutoffs = []

        def blocked(selector, cutoff):
            cutoffs.append(cutoff)
            started.set()
            if not release.wait(timeout=12):
                raise AssertionError("test failed to release guard")
            return original(selector, cutoff)

        def tracked(*args):
            try:
                return a._launch(*args)
            finally:
                guard_returned.set()

        ctx.token.trust.observe.side_effect = blocked
        result = None
        try:
            with patch.object(b, "_launch", side_effect=tracked) as launch:
                result = w._execute(handle, ctx, self.parent)
            self.assertTrue(started.is_set())
            self.assertFalse(guard_returned.is_set())
            self.assertEqual(1, launch.call_count)
            self.assertEqual([1, 0], result["backend"]["issuance"])
            self.assertIn("COMPLETION_UNKNOWN", result["uncertainties"])
            pending_audit = ctx.token.material.capture_audit()
            self.assertEqual("COMPLETION_UNKNOWN", pending_audit["status"])
            row = next(row for row in result["backend"]["receipts"] if row["id"] == "uri")
            self.assertEqual([row["observation_deadline"]], cutoffs)
            self.assertGreaterEqual(time.monotonic(), cutoffs[0])
        finally:
            release.set()
            self.assertTrue(guard_returned.wait(timeout=5))
            if result and result["outstanding_resources"]:
                for name in ("outer_fd", "wrapper_fd", "owned_parent_fd"):
                    fd = result["outstanding_resources"].get(name)
                    if fd is not None:
                        os.close(fd)
        self.assert_no_fixture_issuance(ctx)
        self.real_launch.assert_not_called()
        self.socket.assert_not_called()
        after_release = ctx.token.material.capture_audit()
        self.assertEqual("LATE", after_release["records"][0]["state"])
        if terminals := os.environ.get("WRAPPER_TEST_TERMINALS"):
            (Path(terminals) / "blocked-guard.json").write_bytes(c._canonical({
                "terminal": result, "audit_before_release": pending_audit, "audit_after_release": after_release,
                "recording_process_calls": len(self.recordings(ctx)),
                "production_process_calls": self.real_launch.call_count,
            }))

    def test_audit_caps_and_unsaved_status(self):
        handle, ctx, _ = self.build()
        provenance = self.admit(handle, ctx)
        request = a._request("uri", {})
        for _ in range(130):
            p._guard(request, provenance, time.monotonic() + 1)
        with self.assertRaises(PermissionError):
            p._guard(request, provenance, time.monotonic() + 1)
        audit = ctx.token.material.capture_audit()
        self.assertEqual(130, len(audit["records"]))
        self.assertTrue(all(len(row) <= 2048 for row in provenance.audit))
        self.assertLessEqual(sum(map(len, provenance.audit)), 524288)
        self.assertEqual("INCOMPLETE", audit["status"])
        self.assertEqual("UNSAVED_CALLER_CAPTURE_REQUIRED", audit["persistence"])
        root = json.loads(ctx.token.material.root)
        for row in audit["records"]:
            self.assertEqual(ctx.token.trust.pins.root_sha256, row["root"])
            for key in ("request", "evidence", "capabilities"):
                self.assertEqual(root[key], row[key])
            for key in ("authorization", "core"):
                self.assertEqual(root["execution"][key], row[key])

    def test_positive_dispatch_and_authoritative_candidate(self):
        handle, ctx, _ = self.build()
        with patch.object(b, "_launch", wraps=a._launch) as launch:
            result = w._execute(handle, ctx, self.parent)
        self.assertEqual("TWO_COMPLETE_PASSES_NO_RELEVANT_DRIFT", result["campaign"],
                         (result["error"], (result["backend"] or {}).get("error"), self.recordings(ctx)))
        self.assertEqual("QUALIFIED_COLLISION_INVENTORY", result["qualification"])
        self.assertEqual("PRODUCTION", result["request"]["domain"])
        self.assertEqual("SYNTHETIC", result["evidence_domain"])
        self.assertEqual("FINAL_MANIFEST_VERIFIED", result["persistence"])
        self.assertTrue(result["no_retry"])
        self.assertFalse(result["host_execution_authority"])
        self.assertIsNone(result["actual_selection"])
        self.assertIsNone(result["current_sensor_configuration"])
        self.assertIsNone(result["actual_capture_interface"])
        self.assertEqual((), ctl.SENSOR_PATHS)
        self.assertEqual(2, sum(call.args[0].key == "uri" for call in launch.call_args_list))
        self.assertEqual(sum(result["backend"]["issuance"]), len(launch.call_args_list))
        self.backend.assert_called_once()
        self.claim.assert_called_once()
        backend = self.backend.call_args
        self.assertIs(backend.kwargs["inherited_deadline"], backend.args[4].owner)
        self.assertEqual(result["started"], backend.args[4].owner.started)
        self.assertIsNone(backend.kwargs["inert_driver"])
        self.assertEqual("backend", backend.kwargs["evidence_namespace"])
        self.assertEqual({"backend", "wrapper"}, {entry.name for entry in (self.parent_path / "once").iterdir()})
        rows = [row for row in result["backend"]["receipts"] if row.get("observation_deadline") is not None]
        rows.sort(key=lambda row: row["started"])
        self.assertEqual([(row["id"], row["observation_deadline"]) for row in rows],
                         [(call.args[0].key, call.args[-1]) for call in launch.call_args_list])
        self.assertEqual(len(rows), len(ctx.token.material.capture_audit()["records"]))
        self.assertEqual(len(rows), len(self.recordings(ctx)))
        self.assertEqual(len(rows), self.fixture_dispatch.call_count)
        self.assertEqual([call.args[0].argv for call in launch.call_args_list],
                         [argv for argv, _ in self.recordings(ctx)])
        for _, settings in self.recordings(ctx):
            self.assertEqual(dict(env=dict(a._ENV), cwd=ctx.cwd, shell=False, stdin=a.subprocess.DEVNULL,
                                  stdout=a.subprocess.PIPE, stderr=a.subprocess.PIPE,
                                  close_fds=True, start_new_session=True), settings)
        candidate_path = self.parent_path / "once/wrapper/result-candidate.json"
        original = candidate_path.read_bytes()
        candidate = json.loads(original)
        self.assertEqual("PENDING", candidate["finalization"])
        self.assertIsNone(candidate["qualification"])
        self.assertEqual("CALLER_RECEIPT_REQUIRED", result["terminal_return_storage"])
        self.assertIsNone(w._execute(handle, ctx, self.parent)["qualification"])
        self.assertEqual(original, candidate_path.read_bytes())
        self.backend.assert_called_once()
        self.real_launch.assert_not_called()
        self.socket.assert_not_called()
        if terminals := os.environ.get("WRAPPER_TEST_TERMINALS"):
            (Path(terminals) / "production-shaped-terminal.json").write_bytes(c._canonical(result))
            (Path(terminals) / "production-shaped-continuity.json").write_bytes(
                c._canonical(ctx.token.material.capture_audit()))
            shutil.copytree(self.parent_path / "once", Path(terminals) / "production-shaped.evidence")

    def test_last_observation_failure_is_visible(self):
        handle, ctx, _ = self.build(exit_at_end=5)
        result = w._execute(handle, ctx, self.parent)
        self.assertIsNone(result["qualification"])
        self.assertEqual("PARTIAL_CAMPAIGN", result["campaign"])
        self.assertEqual([5], [row["returncode"] for row in result["backend"]["receipts"]
                               if row.get("final_observation_failure")])
        self.real_launch.assert_not_called()

    def test_production_shaped_closeout_failure_cannot_qualify(self):
        supervise = w._supervise
        for state in ("FAILED", "COMPLETED_LATE"):
            with self.subTest(state=state):
                handle, ctx, _ = self.build(edit_scope=lambda scope: scope.update(attempt=state.lower()))

                def fail_close(label, cutoff, work):
                    result = supervise(label, cutoff, work)
                    if label == "wrapper-close":
                        raise w._OperationRefused(label, state)
                    return result

                with patch.object(w, "_supervise", side_effect=fail_close):
                    result = w._execute(handle, ctx, self.parent)
                self.assertIsNone(result["qualification"])
                self.assertEqual("CLOSE_UNVERIFIED", result["persistence"])
                for name in ("outer_fd", "owned_parent_fd"):
                    os.close(result["outstanding_resources"][name])
