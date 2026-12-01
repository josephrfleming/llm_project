import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from evidence_first_soc.collision_inventory_v1 import _admission as a
from evidence_first_soc.collision_inventory_v1 import _backend as b
from evidence_first_soc.collision_inventory_v1 import _capture as cp
from evidence_first_soc.collision_inventory_v1 import _evidence_store as es
from evidence_first_soc.collision_inventory_v1 import _supervision as sup
from evidence_first_soc.collision_inventory_v1 import controller as c
from evidence_first_soc.collision_inventory_v1 import selection
from test_inventory import NETWORK_UUID, fixtures, network


HERE = Path(__file__).resolve().parent
CHILD = HERE / "campaign_child.py"
INTERPRETER = Path(sys.executable).resolve()
POPEN = subprocess.Popen


class Driver:
    no_descendants = True

    def __init__(self, records, order):
        self.order = order
        self.records = records
        self.keys = []

    def __call__(self, request):
        index = len(self.keys)
        self.keys.append(request.key)
        row = self.records[1 + index // self.order, request.key]
        payload = [base64.b64encode(x).decode("ascii") for x in (row.stdout, row.stderr)]
        return POPEN([str(INTERPRETER), "-I", str(CHILD), *payload, str(row.returncode)],
                     cwd=HERE, env={"LANG": "C", "LC_ALL": "C"}, stdin=subprocess.DEVNULL,
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True,
                     start_new_session=True)


class BackendCorrectionTests(unittest.TestCase):
    def setUp(self):
        self.records = fixtures()
        network(self.records)
        self.fixture = c._collect_fixture(c._FixtureTransport(self.records))
        self.order = [(r["pass"], r["id"]) for r in sorted(
            self.fixture.receipts, key=lambda r: (r["pass"], r["started"] or 0))
                      if r["state"] == "COMPLETED"]
        self.driver = Driver(self.records, len(self.order) // 2)
        self.root = self.enterContext(tempfile.TemporaryDirectory(dir=HERE))
        self.parent = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.parent)
        self.binding = a._Binding("attempt", "a" * 64, "b" * 64, self.root)
        expiry = time.monotonic() + 120
        self.endpoint = a._Endpoint(self.binding, expiry, "qemu:///system", "inert endpoint",
                                    "BOUND_LOCAL_READONLY_NONACTIVATING")
        self.clients = tuple(a._Client(self.binding, expiry, path, f"fixture:{path}", "c" * 64,
                                       "synthetic", a._SCHEMA[path],
                                       "NO_DESCENDANTS_BOUND_TO_EXACT_CLIENT") for path in a._PROGRAMS)

    def collect(self, **kwargs):
        args = dict(binding=self.binding, endpoint=self.endpoint, clients=self.clients,
                    provenance=a._SYNTHETIC, inert_driver=self.driver)
        args.update(kwargs)
        with patch.object(a.subprocess, "Popen", side_effect=AssertionError("production launcher")):
            return b._collect_private(self.parent, **args)

    def test_admission_zero_issuance(self):
        for override in (
            {"provenance": None}, {"provenance": True}, {"endpoint": None},
            {"endpoint": {"admitted": True}}, {"endpoint": replace(self.endpoint, expires=0)},
            {"endpoint": replace(self.endpoint, uri="qemu+ssh://remote/system")},
            {"endpoint": replace(self.endpoint, nonactivation="readonly")},
            {"endpoint": replace(self.endpoint, endpoint_identity="")},
            {"binding": replace(self.binding, source_sha256="d" * 64)},
            {"binding": replace(self.binding, cwd="relative")},
            {"clients": self.clients[:-1]}, {"clients": list(self.clients)},
            *({"clients": (replace(self.clients[0], **bad), *self.clients[1:])} for bad in (
                {"schema": "unknown"}, {"path": "virsh"}, {"sha256": "x" * 64}, {"expires": 0},
                {"binding": replace(self.binding, contract_sha256="d" * 64)},
                {"version": ""}, {"identity": ""}, {"containment": "UNKNOWN"})),
        ):
            with self.subTest(override=override):
                result = self.collect(**override)
                self.assertEqual([0, 0], result.issuance)
                self.assertEqual([], self.driver.keys)
                self.assertEqual([], os.listdir(self.root))
        with self.assertRaises(PermissionError):
            a._launch(a._request("uri", {}), {}, self.binding, self.endpoint, self.clients, a._SYNTHETIC)

    def test_request_exact_and_same_pass(self):
        facts = self.fixture.passes[0]
        for key in c.STATIC.keys() | {key for _, key in self.order}:
            with self.subTest(key=key):
                request = a._request(key, facts)
                self.assertEqual(c.argv_for(key), request.argv)
                self.assertEqual(c.ENVIRONMENT, dict(request.environment))
        for key, data in (
            ("/bin/sh", {}), ("uri --help", {}), (f"network/info/{NETWORK_UUID}", {}),
            (f"network/live/{NETWORK_UUID}", {"networks": [NETWORK_UUID]}),
            (f"network/new/{NETWORK_UUID}", facts), (f"domain/info/{NETWORK_UUID}", facts),
            (f"network/info/{NETWORK_UUID.upper().replace('1', 'A')}", facts),
        ):
            with self.subTest(key=key), self.assertRaises((PermissionError, ValueError)):
                a._request(key, data)
        request = a._request("uri", {})
        for invalid in (replace(request, argv=("virsh", "uri")),
                        replace(request, argv=request.argv + ("--help",)),
                        replace(request, argv=("/bin/sh",)),
                        replace(request, environment=(("PATH", "/usr/bin"),))):
            with self.subTest(request=invalid), self.assertRaises(PermissionError):
                a._launch(invalid, {}, self.binding, self.endpoint, self.clients,
                          a._SYNTHETIC, self.driver)
        self.assertEqual(self.driver.keys, [])

    def test_two_pass_durable_inert_campaign(self):
        result = self.collect()
        snapshot = result.snapshot
        self.assertEqual(selection.STABLE, snapshot.status, snapshot.error)
        issued = [r for r in snapshot.receipts if r["state"] == "COMPLETED"]
        issued.sort(key=lambda r: r["started"])
        self.assertEqual(self.driver.keys, [r["id"] for r in issued])
        self.assertEqual([self.driver.order] * 2, result.issuance)
        self.assertEqual([r["id"] for r in issued[:self.driver.order]],
                         [r["id"] for r in issued[self.driver.order:]])
        self.assertEqual(result.deadline, snapshot.started + 120)
        self.assertTrue(all(r["observation_deadline"] <= result.deadline - 5 for r in issued))
        self.assertTrue(all(r["remaining_before"] == c.TOTAL_BYTES - sum(
            prior[s]["captured_bytes"] for prior in issued[:i] for s in ("stdout", "stderr"))
                            for i, r in enumerate(issued)))
        self.assertIsNone(selection.select(snapshot, now=snapshot.finished,
                                           clock_context=snapshot.clock_context)["selected"])
        attempt = Path(self.root) / "attempt"
        manifest = json.loads((attempt / "manifest.json").read_bytes())
        self.assertEqual(set(manifest["files"]), {p.name for p in attempt.iterdir()} - {"manifest.json"})
        for name, meta in manifest["files"].items():
            raw = (attempt / name).read_bytes()
            self.assertEqual(meta, {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
        for row in issued:
            for label, name in row["files"].items():
                self.assertEqual(row[label]["full_sha256"], manifest["files"][name]["sha256"])
        export = os.environ.get("EFS_INERT_TEST_EXPORT")
        if export:
            shutil.copytree(attempt, export)

    def test_final_observation_failure_and_containment(self):
        self.records[2, "bridge"] = c.Transcript(b"[]", returncode=13)
        result = self.collect()
        self.assertEqual("INCOMPLETE", result.snapshot.status)
        self.assertEqual([self.driver.order] * 2, result.issuance)
        receipt = next(r for r in result.snapshot.receipts if r.get("final_observation_failure"))
        self.assertEqual((2, "bridge", 13), (receipt["pass"], receipt["id"], receipt["returncode"]))
        self.assertEqual("RECEIPT_AND_STREAMS_VERIFIED", receipt["persistence"])
        self.driver = Driver(self.records, self.driver.order)
        binding = replace(self.binding, attempt="uncertain")
        self.driver.no_descendants = False
        result = self.collect(binding=binding, endpoint=replace(self.endpoint, binding=binding),
                              clients=tuple(replace(row, binding=binding) for row in self.clients))
        self.assertEqual(["uri"], self.driver.keys)
        self.assertEqual("UNRESOLVED", result.snapshot.receipts[0]["containment"])

    def test_shared_aggregate_refusal(self):
        first_pass_bytes = self.fixture.captured_bytes // 2
        with patch.object(c, "TOTAL_BYTES", first_pass_bytes + 1):
            result = self.collect()
        self.assertEqual([self.driver.order, 1], result.issuance)
        self.assertEqual(first_pass_bytes + 1, result.snapshot.captured_bytes)
        self.assertEqual("INCOMPLETE", result.snapshot.status)

    def test_blocked_launch_stops_and_reports_worker(self):
        release = threading.Event()
        done = threading.Event()

        def blocked(_):
            try:
                release.wait(1)
                raise OSError("injected late launch failure")
            finally:
                done.set()

        # Keep normal reserve equations with a short inherited issue window.
        with patch.object(b, "_Deadline", return_value=sup._Deadline(time.monotonic() - 114.9)),                 patch.object(c, "TERMINATION", 0.02):
            try:
                result = self.collect(inert_driver=blocked)
                self.assertEqual([1, 0], result.issuance)
                self.assertEqual("UNRESOLVED_OPERATION", result.evidence_state)
                self.assertEqual("COMPLETION_UNKNOWN", result.operations[-1]["state"])
                self.assertIsNotNone(result.operations[-1]["worker"])
                self.assertFalse(done.is_set())
            finally:
                release.set()
                self.assertTrue(done.wait(0.5))

    def test_final_readback_rejects_equal_length_changed_bytes(self):
        with es._EvidenceStore(self.parent, "tamper") as store:
            store.write("stdout", b"original")
            (Path(self.root) / "tamper" / "stdout").write_bytes(b"modified")
            with self.assertRaises(es._PersistenceRefused):
                store.finalize({"stdout"})

    def test_blocked_storage_primitives_and_close(self):
        for stage, phase in (("mkdir", "init"), ("open", "init"), ("fsync", "init"),
                             ("open", "write"), ("write", "write"), ("link", "write"),
                             ("fsync", "write"), ("read", "write"), ("fsync", "dir"),
                             ("listdir", "final"), ("read", "final"), ("close", "close")):
            with self.subTest(stage=stage, phase=phase):
                release = threading.Event()
                done = threading.Event()
                original = getattr(os, stage)
                attempt = f"{stage}-{phase}"

                def block(*args, **kwargs):
                    if phase == "dir" and args[0] != store.fd:
                        return original(*args, **kwargs)
                    release.wait(0.5)
                    raise OSError("injected blocked operation")

                def run():
                    try:
                        with patch.object(es.os, stage, side_effect=block):
                            return work()
                    finally:
                        done.set()

                if phase == "init":
                    store = None
                    work = lambda: es._EvidenceStore(self.parent, attempt)
                else:
                    store = es._EvidenceStore(self.parent, attempt)
                    if phase in ("final", "close"):
                        store.write("stdout", b"evidence")
                    if phase == "final":
                        work = lambda: store.finalize({"stdout"})
                    elif phase == "close":
                        work = lambda: store.__exit__()
                    else:
                        work = lambda: store.write("stdout", b"evidence")

                try:
                    with self.assertRaises(sup._OperationRefused) as thrown:
                        sup._supervise(f"{phase}:{stage}", time.monotonic() + 0.03, run)
                    self.assertEqual("COMPLETION_UNKNOWN", thrown.exception.record["state"])
                    self.assertFalse(done.is_set())
                finally:
                    release.set()
                    self.assertTrue(done.wait(0.5))
                    if store is not None and store.fd is not None:
                        store.__exit__()

    def test_exhausted_or_late_boundary(self):
        with self.assertRaises(sup._OperationRefused) as thrown:
            sup._supervise("exhausted", time.monotonic(), lambda: self.fail("issued"))
        self.assertEqual("NOT_STARTED_DEADLINE", thrown.exception.record["state"])
        for stage in ("persist", "manifest-finalize"):
            with self.subTest(stage=stage):
                actual = time.monotonic
                late = actual() + 1
                with patch.object(sup.time, "monotonic", side_effect=[late - 1, late - 1,
                                                                      late, late, late, late]):
                    with self.assertRaises(sup._OperationRefused) as thrown:
                        sup._supervise(stage, late, lambda: None)
                self.assertEqual("COMPLETED_LATE", thrown.exception.record["state"])

    def test_early_overflow_uses_one_cleanup_window(self):
        child = self.inert_child("overflow")
        started = time.monotonic()
        try:
            result = cp._capture_owned(child, started=started, deadline=started + 120,
                                       response_cap=1, remaining_bytes=1)
            self.assertTrue(result.stdout.overflow)
            self.assertIsNone(result.stdout.receipt()["full_sha256"])
            self.assertEqual(("SIGTERM", "SIGKILL"), result.termination_requests)
            self.assertEqual(-9, result.returncode)
            self.assertLess(result.ended - started, 1)
        finally:
            self.reap(child)

    def inert_child(self, *args):
        return POPEN([str(INTERPRETER), "-I", str(CHILD), *args], cwd=HERE,
                     env={"LANG": "C", "LC_ALL": "C"}, stdin=subprocess.DEVNULL,
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True,
                     start_new_session=True)

    @staticmethod
    def reap(child):
        if child.poll() is None:
            child.kill()
            child.wait(timeout=1)

    def test_late_capture_after_leader_poll(self):
        child = self.inert_child("", "", "0")
        started = time.monotonic()
        poll = child.poll

        def delayed():
            result = poll()
            time.sleep(0.25)
            return result

        try:
            with patch.object(child, "poll", side_effect=delayed):
                result = cp._capture_owned(child, started=started, deadline=started + 5.2,
                                           response_cap=16, remaining_bytes=16)
            self.assertTrue(result.stdout.eof and result.stderr.eof)
            self.assertEqual("TIMED_OUT", result.status)
            self.assertFalse(result.parser_eligible)
        finally:
            self.reap(child)

    def test_blocked_pipe_setup_retains_child_ownership_record(self):
        release = threading.Event()
        returned = threading.Event()
        children = []
        original = os.set_blocking

        class PipeDriver:
            no_descendants = True

            def __call__(_, request):
                child = self.inert_child("", "", "0")
                children.append(child)
                return child

        def setup(fd, mode):
            try:
                release.wait(0.7)
                return original(fd, mode)
            finally:
                returned.set()

        with patch.object(cp.os, "set_blocking", side_effect=setup), \
                patch.object(b, "_Deadline", return_value=sup._Deadline(time.monotonic() - 114.8)), \
                patch.object(c, "TERMINATION", 0.02):
            try:
                result = self.collect(inert_driver=PipeDriver())
                self.assertEqual([1, 0], result.issuance)
                self.assertEqual("UNRESOLVED_OPERATION", result.evidence_state)
                row = result.snapshot.receipts[0]
                self.assertEqual(children[0].pid, row["ownership_at_return"]["pid"])
                self.assertFalse(returned.is_set())
            finally:
                release.set()
                self.assertTrue(returned.wait(0.5))
                deadline = time.monotonic() + 1
                workers = [t for t in threading.enumerate() if t.name == "launch/capture/cleanup"]
                for worker in workers:
                    worker.join(timeout=max(0, deadline - time.monotonic()))
                    self.assertFalse(worker.is_alive())
                for child in children:
                    self.reap(child)

    def test_reap_uncertain_stops_before_next_observation(self):
        children = []
        driver = self.driver

        class UnreapedDriver:
            no_descendants = True

            def __call__(_, request):
                child = driver(request)
                children.append(child)
                return child

        try:
            with patch.object(cp.os, "waitid", return_value=None), \
                    patch.object(b, "_Deadline", return_value=sup._Deadline(time.monotonic() - 114.7)):
                result = self.collect(inert_driver=UnreapedDriver())
            self.assertEqual([1, 0], result.issuance)
            self.assertEqual("INCOMPLETE", result.snapshot.status)
            self.assertEqual("UNRESOLVED", result.snapshot.receipts[0]["containment"])
            self.assertEqual(["uri"], driver.keys)
        finally:
            for child in children:
                self.reap(child)

    def test_outer_deadline_tracks_early_overflow_with_blocked_pipe_close(self):
        release = threading.Event()
        closing = threading.Event()
        reaped = []
        children = []
        cutoffs = []
        real_capture = cp._capture_owned

        def capture(child, **kwargs):
            try:
                return real_capture(child, **kwargs)
            finally:
                cutoffs.append(kwargs["cleanup"].actual)

        def driver(_):
            child = self.inert_child("overflow")
            original_close = child.stdout.close
            children.append((child, original_close))

            def blocked_close():
                reaped.append(child.returncode)
                closing.set()
                release.wait(2.5)
                original_close()

            child.stdout.close = blocked_close
            return child

        try:
            with patch.object(b, "_capture_owned", side_effect=capture), \
                    patch.object(c, "RESPONSE_BYTES", 1):
                result = self.collect(inert_driver=driver)
                row = result.snapshot.receipts[0]
                cutoff = row["cleanup_deadline"]
                self.assertTrue(closing.is_set())
                self.assertEqual([-9], reaped)
                self.assertEqual([1, 0], result.issuance)
                self.assertEqual("INCOMPLETE", result.snapshot.status)
                self.assertEqual("COMPLETION_UNKNOWN", row["state"])
                self.assertFalse(row["parser_eligible"])
                self.assertEqual(children[0][0].pid, row["ownership_at_return"]["pid"])
                operation = result.operations[0]
                self.assertIsNotNone(operation["worker"])
                self.assertEqual(cutoff, operation["cutoff"])
                self.assertLess(cutoff, row["observation_deadline"])
                self.assertLessEqual(result.snapshot.finished, cutoff + 0.2)
        finally:
            release.set()
            for worker in threading.enumerate():
                if worker.name == "launch/capture/cleanup":
                    worker.join(1)
                    self.assertFalse(worker.is_alive())
            for child, original_close in children:
                self.reap(child)
                original_close()
                child.stderr.close()
        self.assertEqual([cutoff], cutoffs)

    def test_exception_near_cleanup_end_cannot_restart_reap_budget(self):
        children = []
        bounds = []
        signals = []
        polls = []
        real_capture = cp._capture_owned
        killpg = os.killpg

        def driver(_):
            child = self.inert_child("overflow")
            children.append((child, child.poll))
            child.poll = lambda: polls.append(time.monotonic())
            return child

        def capture(child, **kwargs):
            bounds.append(kwargs["cleanup"])
            return real_capture(child, **kwargs)

        def signal_group(pid, sig):
            if sig == cp.signal.SIGTERM:
                time.sleep(max(0, bounds[0].actual - 0.06 - time.monotonic()))
                raise OSError("injected near the cleanup deadline")
            signals.append(time.monotonic())
            return killpg(pid, sig)

        try:
            with patch.object(b, "_capture_owned", side_effect=capture), \
                    patch.object(cp.os, "killpg", side_effect=signal_group), \
                    patch.object(c, "RESPONSE_BYTES", 1):
                result = self.collect(inert_driver=driver)
                for worker in threading.enumerate():
                    if worker.name == "launch/capture/cleanup":
                        worker.join(0.2)
                        self.assertFalse(worker.is_alive())
            row = result.snapshot.receipts[0]
            cutoff = bounds[0].actual
            self.assertEqual(cutoff, row["cleanup_deadline"])
            self.assertEqual(cutoff, result.operations[0]["cutoff"])
            self.assertEqual(1, len(signals))
            self.assertTrue(polls)
            self.assertLessEqual(max(signals + polls), cutoff + 0.01)
            self.assertLessEqual(result.snapshot.finished, cutoff + 0.2)
            self.assertEqual([1, 0], result.issuance)
            self.assertEqual("INCOMPLETE", result.snapshot.status)
            self.assertFalse(row["parser_eligible"])
        finally:
            for child, poll in children:
                child.poll = poll
                self.reap(child)
                child.stdout.close()
                child.stderr.close()

    def test_observation_closeout_refuses_late_parse_and_receipt_failures(self):
        from types import SimpleNamespace

        monotonic = time.monotonic
        write = es._EvidenceStore.write
        read = os.read
        parse_bridge = c.p.parse_bridge
        per_pass = self.driver.order
        last = f"p2-{per_pass - 1:02}.json"
        for case in ("parse-late", "readback-failed", "receipt-late", "receipt-unknown",
                     "final-timing"):
            with self.subTest(case=case):
                self.driver = Driver(self.records, per_pass)
                binding = replace(self.binding, attempt=case)
                directory = Path(self.root) / case
                release = threading.Event()
                done = threading.Event()
                timing = {"worker": None, "caller_late": False, "close": False}
                caller = threading.get_ident()

                def supervisor_clock():
                    return monotonic() + (5 if timing["worker"] is threading.current_thread() else 0)

                def adapter_clock():
                    late = timing["caller_late"] and threading.get_ident() == caller
                    return monotonic() + (5 if late else 0)

                def parser(*args):
                    result = parse_bridge(*args)
                    if case == "parse-late" and len(self.driver.keys) == per_pass * 2:
                        timing["worker"] = threading.current_thread()
                    return result

                def persistence(store, name, raw):
                    if name != last:
                        return write(store, name, raw)
                    if case == "readback-failed":
                        def mismatched(fd, size):
                            data = read(fd, size)
                            if data:
                                return b"!" + data[1:]
                            return data
                        with patch.object(es.os, "read", side_effect=mismatched):
                            return write(store, name, raw)
                    write(store, name, raw)
                    if case == "receipt-late":
                        timing["worker"] = threading.current_thread()
                    if case == "receipt-unknown":
                        try:
                            release.wait(1)
                        finally:
                            # The adapter intentionally leaves an unresolved store
                            # with its worker. Release this test-owned descriptor.
                            store.__exit__()
                            done.set()

                def supervise(label, cutoff, work):
                    target = label == f"persist:{last}"
                    if target and case == "receipt-unknown":
                        cutoff = min(cutoff, monotonic() + 0.1)
                    value = sup._supervise(label, cutoff, work)
                    if target and case == "final-timing":
                        timing["caller_late"] = True
                    if label == "store-close":
                        timing["close"] = True
                    return value

                try:
                    with patch.object(es._EvidenceStore, "write", persistence), \
                            patch.object(c.p, "parse_bridge", side_effect=parser), \
                            patch.object(b, "_supervise", side_effect=supervise), \
                            patch.object(b, "time", SimpleNamespace(monotonic=adapter_clock)), \
                            patch.object(sup, "time", SimpleNamespace(monotonic=supervisor_clock)):
                        result = self.collect(binding=binding,
                                              endpoint=replace(self.endpoint, binding=binding),
                                              clients=tuple(replace(row, binding=binding)
                                                            for row in self.clients))
                    self.assertEqual("INCOMPLETE", result.snapshot.status)
                    self.assertEqual([per_pass, per_pass], result.issuance)
                    issued = sorted(
                        (row for row in result.snapshot.receipts if row["started"] is not None),
                        key=lambda row: row["started"])
                    self.assertEqual([row["id"] for row in issued], self.driver.keys)
                    self.assertEqual(self.driver.keys[:per_pass], self.driver.keys[per_pass:])
                    failed, = [r for r in result.snapshot.receipts
                               if r.get("final_observation_failure")]
                    self.assertEqual((2, "bridge"), (failed["pass"], failed["id"]))
                    self.assertFalse(failed["parser_eligible"])
                    self.assertEqual("COMPLETED", failed["capture_status"])
                    expected = {"readback-failed": "FAILED", "receipt-unknown": "COMPLETION_UNKNOWN"}
                    self.assertEqual(expected.get(case, "COMPLETED_LATE"), failed["state"])
                    good = [row for row in result.snapshot.receipts if row.get("parser_eligible")]
                    self.assertEqual(per_pass * 2 - 1, len(good))
                    self.assertEqual(2, len(failed["verified_stream_files"]))
                    self.assertEqual(case != "receipt-unknown", timing["close"])
                    if case == "parse-late":
                        self.assertFalse((directory / last).exists())
                    else:
                        partial = json.loads((directory / last).read_bytes())
                        self.assertEqual("CLOSEOUT_PENDING", partial["state"])
                        self.assertFalse(partial["parser_eligible"])
                    if case in {"parse-late", "receipt-late"}:
                        self.assertEqual("VERIFIED", failed["failure_record_persistence"])
                        failure = json.loads((directory / failed["failure_record"]).read_bytes())
                        self.assertFalse(failure["parser_eligible"])
                        self.assertTrue(failure["final_observation_failure"])
                    elif case == "final-timing":
                        self.assertEqual("VERIFIED_PARTIAL", failed["capture_record_persistence"])
                        self.assertEqual("NOT_SAVED", failed["failure_record_persistence"])
                    else:
                        self.assertEqual("UNVERIFIED", failed["capture_record_persistence"])
                        self.assertNotEqual("VERIFIED", failed["failure_record_persistence"])
                finally:
                    release.set()
                    if case == "receipt-unknown":
                        self.assertTrue(done.wait(1))
