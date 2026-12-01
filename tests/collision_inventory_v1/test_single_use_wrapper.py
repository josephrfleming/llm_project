import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from evidence_first_soc.collision_inventory_v1 import _admission as a
from evidence_first_soc.collision_inventory_v1 import _backend as b
from evidence_first_soc.collision_inventory_v1 import _single_use_wrapper as w
from evidence_first_soc.collision_inventory_v1 import _wrapper_contracts as c
from evidence_first_soc.collision_inventory_v1 import controller
from test_inventory import fixtures, network, put, raw


UUIDS = ("eab1e6f5-1a92-4d71-8d84-1a4ba9de3b10", "da0fab21-626d-4648-a203-e02a9c1f8920")


class SingleUseWrapperTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.parent = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.parent)
        info = os.fstat(self.parent)
        docs = Path(__file__).resolve().parents[2] / "docs/collision_inventory_v1"
        manifest_path = os.environ.get("WRAPPER_TEST_SOURCE_MANIFEST")
        manifest = Path(manifest_path).read_bytes() if manifest_path else Path(__file__).read_bytes()
        self.context = c._Context(os.getcwd(), str(self.root), info.st_dev, info.st_ino, "a" * 64,
                                  "synthetic test clock", c._hash(manifest),
                                  tuple(sorted((name, c._hash((docs / name).read_bytes()))
                                               for name in c._POLICIES)), c._TOKEN)
        self.enterContext(patch.object(a.subprocess, "Popen", side_effect=AssertionError("production launcher")))
        self.invocation = self.enterContext(patch.object(b, "_collect_private", wraps=b._collect_private))

    def handle(self, *, production=False, edit=lambda scope, rows, request: None, ids=UUIDS,
               last_code=0, inputs=None):
        ctx = self.context
        now = time.monotonic()
        prefix = c._PREFIX + ("" if production else "synthetic.")
        scope = dict(attempt="once", source=c._LINEAGE, accepted=dict(c._ACCEPTED), build=ctx.build,
                     policies=dict(ctx.policies), cwd=ctx.cwd, parent=ctx.parent, device=ctx.device,
                     inode=ctx.inode, custody=ctx.custody, clock=ctx.clock,
                     issued=now - 1, not_before=now - 1, expires=now + 180)
        common = {"scope": scope, "expires": now + 170}
        rows = [dict(common, schema=prefix + "endpoint/1", uri=a._URI, endpoint_identity="synthetic",
                     nonactivation="BOUND_LOCAL_READONLY_NONACTIVATING")]
        rows.extend(dict(common, schema=prefix + "client/1", path=path, identity="inert:" + path,
                         sha256="b" * 64, version="synthetic", client_schema=a._SCHEMA[path],
                         containment="NO_DESCENDANTS_BOUND_TO_EXACT_CLIENT") for path in a._PROGRAMS)
        request = dict(schema=prefix + "request/1", domain="PRODUCTION" if production else "SYNTHETIC",
                       scope=scope, network_uuid=ids[0], fresh_uuid=ids[1])
        edit(scope, rows, request)
        caps = tuple(map(c._canonical, rows))
        request.update(endpoint=c._hash(caps[0]), clients=list(map(c._hash, caps[1:])))
        auth = c._canonical(dict(common, schema=prefix + "authorization/1", core=c._hash(c._canonical(request))))
        request["authorization"] = c._hash(auth)
        if inputs is None:
            inputs = fixtures()
            network(inputs)
        snap = controller._collect_fixture(controller._FixtureTransport(inputs))
        transcripts = tuple(
            tuple((row["id"], inputs[number, row["id"]].stdout, inputs[number, row["id"]].stderr,
                   last_code if number == 2 and row["id"] == "bridge" else 0)
                  for row in snap.receipts if row["state"] == "COMPLETED" and row["pass"] == number)
            for number in (1, 2))
        return w._Handle(c._canonical(request), caps, auth, w._InertDriver(transcripts))

    def execute(self, handle, context=None, name=None):
        result = w._execute(handle, context or self.context, self.parent)
        if name and os.environ.get("WRAPPER_TEST_TERMINALS"):
            receipt = Path(os.environ["WRAPPER_TEST_TERMINALS"]) / (name + ".json")
            with receipt.open("xb") as stream:
                stream.write(c._canonical(result))
            if result.get("attempt_path") and Path(result["attempt_path"]).is_dir():
                shutil.copytree(result["attempt_path"], receipt.with_suffix(".evidence"))
        return result

    def assert_refused(self, result):
        self.assertEqual("REQUEST_REFUSED_BEFORE_ISSUANCE", result["campaign"])
        self.assertIsNone(result["qualification"])
        self.assertEqual(0, self.invocation.call_count)
        self.assertEqual([], list(self.root.iterdir()))

    def test_strict_request_and_identity(self):
        good = self.handle()
        for label, bad in (
            ("oversize", replace(good, request=b" " * 65537)),
            ("duplicate", replace(good, request=b'{"schema":1,' + good.request[1:])),
            ("nonfinite", replace(good, request=good.request.replace(b'"issued":', b'"extra":NaN,"issued":'))),
            ("utf8", replace(good, request=b"\xff")),
            ("depth", replace(good, request=b"[" * 10 + b"1" + b"]" * 10)),
            ("null-byte", replace(good, request=good.request.replace(b"synthetic test", b"\\u0000"))),
            ("record-limit", replace(good, authorization=b" " * 16385)),
            ("driver", replace(good, driver=lambda _: self.fail("driver reached"))),
            ("production", self.handle(production=True)),
            *[(key, self.handle(edit=lambda scope, rows, request: scope.update({key: value})))
              for key, value in (("source", "f" * 64), ("build", "f" * 64), ("accepted", {}),
                                 ("policies", {}), ("clock", "wrong"), ("expires", True),
                                 ("parent", "/does/../not-exist"))],
        ):
            with self.subTest(label=label):
                self.assert_refused(self.execute(bad))
        self.assert_refused(self.execute(good, replace(self.context, token="synthetic")))

    def test_capabilities_and_authorization(self):
        good = self.handle()
        for i in range(4):
            for label, mutate in (
                ("expired", lambda row: row.update(expires=1)),
                ("unknown-field", lambda row: row.update(other=1)),
                ("scope", lambda row: row.update(scope=dict(row["scope"], clock="other"))),
                ("wrong-family", lambda row: row.update(schema="other")),
            ):
                with self.subTest(record=i, label=label):
                    self.assert_refused(self.execute(self.handle(
                        edit=lambda scope, rows, request: mutate(rows[i]))))
            with self.subTest(missing=i):
                self.assert_refused(self.execute(replace(good, capabilities=good.capabilities[:i] + good.capabilities[i + 1:])))
        for i in range(1, 4):
            with self.subTest(client=i):
                self.assert_refused(self.execute(self.handle(
                    edit=lambda scope, rows, request: rows[i].update(client_schema="unsupported"))))
        self.assert_refused(self.execute(replace(good, authorization=b"")))
        self.assert_refused(self.execute(replace(good, authorization=b"{}")))
        self.assert_refused(self.execute(self.handle(
            edit=lambda scope, rows, request: rows[2].update(rows[1]))))

    def test_actual_backend_and_immutable_candidate(self):
        handle = self.handle()
        result = self.execute(handle, name="qualified")
        self.assertEqual("QUALIFIED_COLLISION_INVENTORY", result["qualification"], (result["uncertainties"], result.get("error"),
                                                              (result["backend"] or {}).get("error")))
        self.assertEqual("TWO_COMPLETE_PASSES_NO_RELEVANT_DRIFT", result["campaign"])
        self.assertEqual("SYNTHETIC", result["evidence_domain"])
        self.assertEqual("FINAL_MANIFEST_VERIFIED", result["persistence"])
        self.assertFalse(result["host_execution_authority"])
        self.assertIsNone(result["actual_selection"])
        self.assertIsNone(result["actual_capture_interface"])
        self.assertEqual("NOT_ESTABLISHED", result["packet_visibility"])
        self.assertEqual(1, self.invocation.call_count)
        args = self.invocation.call_args.kwargs
        self.assertEqual(result["started"], args["inherited_deadline"].started)
        self.assertEqual(result["deadline"], args["inherited_deadline"].end)
        self.assertEqual("backend", args["evidence_namespace"])
        self.assertEqual({"backend", "wrapper"}, {p.name for p in (self.root / "once").iterdir()})
        path = self.root / "once/wrapper/result-candidate.json"
        original = path.read_bytes()
        candidate = json.loads(original)
        self.assertEqual("PENDING", candidate["finalization"])
        self.assertIsNone(candidate["qualification"])
        self.assertEqual(c._hash((path.parent / "backend.json").read_bytes()), candidate["backend_identity"])
        self.assertIsNone(self.execute(handle)["qualification"])
        self.assertIsNone(self.execute(self.handle())["qualification"])
        self.assertEqual(original, path.read_bytes())
        self.assertEqual(1, self.invocation.call_count)

    def test_late_or_missing_inherited_owner(self):
        for owner in (None, True, w._Deadline(started=float("nan")),
                      w._Deadline(started=time.monotonic() - 116)):
            with self.subTest(owner=owner), self.assertRaises(PermissionError):
                b._collect_private(self.parent, None, None, None, evidence_namespace="backend",
                                   inherited_deadline=owner)
        self.assertEqual([], list(self.root.iterdir()))

    def test_missing_selection_inputs(self):
        result = self.execute(self.handle(ids=(None, None)), name="missing-selection")
        self.assertEqual("TWO_COMPLETE_PASSES_NO_RELEVANT_DRIFT", result["campaign"])
        self.assertEqual("PROSPECTIVE_SELECTION_INPUT_REQUIRED", result["selection"]["status"])
        self.assertIsNone(result["qualification"])

    def test_selection_refused(self):
        result = self.execute(self.handle(ids=(UUIDS[0], UUIDS[0])), name="refused-selection")
        self.assertEqual("TWO_COMPLETE_PASSES_NO_RELEVANT_DRIFT", result["campaign"])
        self.assertEqual("SELECTION_INPUT_REFUSED", result["selection"]["status"])
        self.assertIsNone(result["qualification"])

    def test_last_observation_failure_is_preserved(self):
        result = self.execute(self.handle(last_code=5), name="last-observation")
        self.assertEqual("PARTIAL_CAMPAIGN", result["campaign"])
        self.assertIsNone(result["qualification"])
        failures = [r for r in result["backend"]["receipts"] if r.get("final_observation_failure")]
        self.assertEqual([5], [r["returncode"] for r in failures])

    def test_claim_race(self):
        handles = [self.handle(), self.handle()]
        with ThreadPoolExecutor(max_workers=2) as workers:
            results = list(workers.map(self.execute, handles))
        self.assertEqual(1, self.invocation.call_count)
        self.assertTrue(all(row["consumed"] for row in results))
        self.assertEqual(1, sum(row["qualification"] is not None for row in results))

    def test_parent_and_existing_symlink(self):
        self.assert_refused(self.execute(self.handle(), replace(self.context, inode=0)))
        path = self.root / "once"
        path.symlink_to(self.root, target_is_directory=True)
        result = self.execute(self.handle())
        self.assertTrue(path.is_symlink())
        self.assertTrue(result["consumed"])
        self.assertEqual(0, self.invocation.call_count)
        self.assertIsNone(result["qualification"])

    def test_matching_request_with_different_parent_descriptor(self):
        other = self.enterContext(tempfile.TemporaryDirectory())
        fd = os.open(other, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        result = w._execute(self.handle(), self.context, fd)
        self.assert_refused(result)
        self.assertEqual([], list(Path(other).iterdir()))

    def test_production_authorization_remains_unprovisioned(self):
        handle = self.handle(production=True)
        with patch.object(c, "_trusted_execution_authorization",
                          wraps=c._trusted_execution_authorization) as trust:
            self.assert_refused(self.execute(handle, name="production-refusal"))
            if self.context.cwd == c._WORKTREE:
                trust.assert_called_once()
        self.assertIs(a._trusted_production_admissions(None, None, None), False)

    def test_unknown_claim_and_late_publication(self):
        release = threading.Event()
        published = threading.Event()
        handle = self.handle()
        claim = w._claim

        def late(*args):
            release.wait(timeout=5)
            store = claim(*args)
            store.__exit__()
            published.set()

        def fast_timeout(label, cutoff, operation):
            if label == "outer-claim":
                cutoff = time.monotonic() + 0.1
            return original(label, cutoff, operation)

        original = w._supervise
        with patch.object(w, "_claim", side_effect=late), patch.object(w, "_supervise", side_effect=fast_timeout):
            result = self.execute(handle, name="unknown-claim")
            self.assertIn("COMPLETION_UNKNOWN", result["uncertainties"])
            self.assertTrue(result["consumed"])
            self.assertIsNone(result["qualification"])
            release.set()
            self.assertTrue(published.wait(timeout=5))
            os.close(result["outstanding_resources"]["owned_parent_fd"])
            self.assertIsNone(self.execute(handle)["qualification"])
            self.assertEqual(0, self.invocation.call_count)

    def test_existing_regular_file_is_preserved(self):
        path = self.root / "once"
        path.write_bytes(b"prior claim")
        result = self.execute(self.handle())
        self.assertEqual(b"prior claim", path.read_bytes())
        self.assertTrue(result["consumed"])
        self.assertEqual(0, self.invocation.call_count)

    def test_exact_owner_and_validation_use_existing_interval(self):
        handle = self.handle(edit=lambda scope, rows, request: scope.update(
            issued=time.monotonic() - 30, not_before=time.monotonic() - 30))
        owner = w._Deadline(started=time.monotonic() - 20)
        with patch.object(w, "_Deadline", return_value=owner) as create:
            result = self.execute(handle, name="inherited")
        self.assertEqual("QUALIFIED_COLLISION_INVENTORY", result["qualification"])
        create.assert_called_once_with()
        self.assertIs(owner, self.invocation.call_args.kwargs["inherited_deadline"])
        self.assertEqual(4, controller.OBSERVATION)
        self.assertEqual(1, controller.TERMINATION)
        self.assertEqual(4, owner.end - owner.storage_end)
        self.assertEqual(1, owner.storage_end - owner.issue_end)
        self.assertGreaterEqual(result["finished"] - owner.started, 20)

    def test_exhausted_prospective_pool(self):
        inputs = fixtures()
        put(inputs, "routes4", raw([dict(dst=prefix, dev="fixture0") for _, _, prefix in w.selection.POOL]))
        result = self.execute(self.handle(inputs=inputs), name="exhausted-selection")
        self.assertEqual("TWO_COMPLETE_PASSES_NO_RELEVANT_DRIFT", result["campaign"])
        self.assertEqual("POOL_EXHAUSTED", result["selection"]["status"])
        self.assertIsNone(result["qualification"])

    def test_count_and_raw_byte_limits_gate_real_backend_result(self):
        actual = self.invocation._mock_wraps
        for index, edit in enumerate((
                lambda result: result.issuance.__setitem__(1, 66),
                lambda result: setattr(result.snapshot, "captured_bytes", controller.TOTAL_BYTES + 1))):
            with self.subTest(index=index):
                def capture(*args, **kwargs):
                    result = actual(*args, **kwargs)
                    self.assertEqual(w.selection.STABLE, result.snapshot.status)
                    edit(result)
                    return result

                self.invocation.side_effect = capture
                handle = self.handle(edit=lambda scope, rows, request: scope.update(attempt=f"ceiling-{index}"))
                result = self.execute(handle, name=f"ceiling-{index}")
                self.assertEqual("PARTIAL_CAMPAIGN", result["campaign"])
                self.assertIsNone(result["qualification"])

    def test_backend_unknown_retains_ownership_and_stops_issuance(self):
        release = threading.Event()
        finished = threading.Event()
        actual = b._supervise

        def delayed(_request, *_args):
            release.wait(timeout=5)
            finished.set()
            raise OSError("synthetic launch did not create a child")

        def shorter(label, cutoff, operation):
            if label == "launch/capture/cleanup":
                cutoff = time.monotonic() + 0.1
            return actual(label, cutoff, operation)

        with patch.object(b, "_launch", side_effect=delayed) as launches, patch.object(b, "_supervise", side_effect=shorter):
            result = self.execute(self.handle(), name="backend-unknown")
            self.assertEqual(1, launches.call_count)
            self.assertEqual([1, 0], result["backend"]["issuance"])
            self.assertCountEqual(["COMPLETION_UNKNOWN", "TERMINATION_OR_CONTAINMENT_UNCERTAIN",
                                   "PERSISTENCE_OR_READBACK_UNCERTAIN"], result["uncertainties"])
            self.assertIsNone(result["qualification"])
            resources = result["outstanding_resources"]
            self.assertIsNotNone(os.fstat(resources["outer_fd"]))
            self.assertIsNotNone(os.fstat(resources["wrapper_fd"]))
            release.set()
            self.assertTrue(finished.wait(timeout=5))
            # The isolated test owns cleanup after releasing its injected blocker.
            os.close(resources["outer_fd"])
            os.close(resources["wrapper_fd"])
            os.close(resources["owned_parent_fd"])

    def test_wrapper_close_and_late_timing_cannot_qualify(self):
        actual = w._supervise
        for case in ("close", "timing"):
            with self.subTest(case=case):
                def fault(name, cutoff, work):
                    value = actual(name, cutoff, work)
                    if case == "close" and name == "wrapper-close":
                        raise w._OperationRefused(name, "FAILED")
                    if case == "timing" and name == "parent-close":
                        clock.return_value = cutoff
                    return value

                handle = self.handle(edit=lambda scope, rows, request: scope.update(attempt=case))
                monotonic = time.monotonic
                with patch.object(w.time, "monotonic", side_effect=monotonic) as clock, patch.object(w, "_supervise", side_effect=fault):
                    def late_clock():
                        return clock.return_value if isinstance(clock.return_value, float) else monotonic()
                    clock.side_effect = late_clock
                    result = self.execute(handle, name=case)
                self.assertEqual("TWO_COMPLETE_PASSES_NO_RELEVANT_DRIFT", result["campaign"])
                self.assertIsNone(result["qualification"])
                self.assertTrue(result["pending_candidate_verified"])
                if case == "timing":
                    self.assertEqual("EXPIRED", result["lifetime"])
                else:
                    self.assertEqual("CLOSE_UNVERIFIED", result["persistence"])
                    os.close(result["outstanding_resources"]["outer_fd"])
                    os.close(result["outstanding_resources"]["owned_parent_fd"])

    def test_prelude_storage_failure_issues_nothing(self):
        real = w._EvidenceStore._publish
        for case, call in (("write", "write"), ("fsync", "fsync"), ("readback", "read")):
            with self.subTest(case=case):
                def fail(store, name, data):
                    if name != "request.json":
                        return real(store, name, data)
                    fault = {"return_value": b""} if case == "readback" else {
                        "side_effect": OSError(f"synthetic {case} failure")}
                    with patch.object(os, call, **fault):
                        return real(store, name, data)

                with patch.object(w._EvidenceStore, "_publish", fail):
                    handle = self.handle(edit=lambda scope, rows, request: scope.update(attempt=case))
                    result = self.execute(handle, name=case + "-failure")
                self.assertEqual(0, self.invocation.call_count)
                self.assertEqual("ATTEMPT_CREATED_NO_OBSERVATION", result["campaign"])
                self.assertIn("PERSISTENCE_OR_READBACK_UNCERTAIN", result["uncertainties"])
                self.assertIsNone(result["qualification"])

    def test_wrapper_manifest_failure(self):
        real = w._EvidenceStore.finalize

        def finalize(store, expected):
            if expected == w._NAMES:
                raise OSError("synthetic wrapper manifest error")
            return real(store, expected)

        with patch.object(w._EvidenceStore, "finalize", finalize):
            result = self.execute(self.handle(), name="manifest-failure")
        self.assertEqual("TWO_COMPLETE_PASSES_NO_RELEVANT_DRIFT", result["campaign"])
        self.assertIn("PERSISTENCE_OR_READBACK_UNCERTAIN", result["uncertainties"])
        self.assertIsNone(result["qualification"])
        wrapper = self.root / "once/wrapper"
        self.assertFalse((wrapper / "manifest.json").exists())
        self.assertEqual("PENDING", json.loads((wrapper / "result-candidate.json").read_bytes())["finalization"])


if __name__ == "__main__":
    unittest.main()
