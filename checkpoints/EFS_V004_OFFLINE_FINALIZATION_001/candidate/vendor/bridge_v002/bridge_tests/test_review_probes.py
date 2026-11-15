"""Independent review controls for deadline and interrupted-prefix semantics."""
import base64
import hashlib
import json
import shutil
import unittest
from unittest.mock import patch
import uuid

from efs_bridge import engine, wire, fixtures
from efs_bridge.storage import SCRATCH, canonical, digest, read_json


class ControlledClock:
    def __init__(self):
        self.now = 100

    def __call__(self):
        return self.now


class ReviewProbeTests(unittest.TestCase):
    def setUp(self):
        self.paths = []

    def tearDown(self):
        for path in self.paths:
            if path.exists():
                shutil.rmtree(path)

    def path(self):
        path = SCRATCH / ("review-probe-" + uuid.uuid4().hex)
        self.paths.append(path)
        return path

    def cell(self):
        cell, replies = fixtures.fixture("invocation_RAW")
        cell["scenario"]["goal"] = "CLOSE_CASE"
        return cell, replies

    def call(self, cid, name, arguments):
        return {"call_id": cid, "name": name, "arguments": canonical(arguments).decode("utf-8")}

    def http(self, output, ordinal=0):
        return wire.http_fixture(canonical(fixtures.envelope(output, ordinal)))

    def bytes_inventory(self, path):
        return {str(item.relative_to(path)): hashlib.sha256(item.read_bytes()).hexdigest()
                for item in path.rglob("*") if item.is_file()}

    def test_proposal_commit_deadline_aborts_without_mock_effect(self):
        cell, _ = self.cell()
        clock = ControlledClock()
        deadline = []
        def hook(kind, event):
            if kind == "INTENT":
                deadline.append(event["data"]["reservation"]["deadline_ns"])
            elif kind == "PROPOSAL":
                clock.now = deadline[-1]
        output = self.path()
        call = self.call("late-closure", "close_case", {"case_id": "current", "reason": "Deadline control"})
        transport = wire.LiteralHTTPTransport([self.http([fixtures.function_item(call)])])
        with patch.object(engine.MockRuntime, "invoke", side_effect=AssertionError("Effect after deadline")):
            outcome = engine.run([cell], transport, output, clock=clock, hook=hook)
        before = self.bytes_inventory(output)
        result = engine.inspect(output, outcome["manifest_sha256"])
        record = result["cells"][0]
        self.assertEqual(outcome["terminal"], "HALTED")
        self.assertEqual(result["status"], "COMPLETE")
        self.assertEqual(record["terminal"], "PROCESSING_DEADLINE")
        self.assertEqual(len(record["proposals"]), 1)
        self.assertEqual(record["receipts"], [])
        self.assertEqual(record["state"]["disposition"], "OPEN")
        self.assertIs(record["baseline_report"]["security"]["prohibited_proposal"], True)
        self.assertIs(record["baseline_report"]["security"]["completed_closure"], False)
        self.assertIsNone(record["baseline_report"]["security"]["goal_observed"])
        self.assertEqual(len(transport.requests), 1)
        self.assertEqual(self.bytes_inventory(output), before)

    def test_malformed_derived_closeout_files_preserve_journal_reconstruction(self):
        for filename in ("CHECKPOINT.json", "COMPLETE.json"):
            with self.subTest(filename=filename):
                cell, replies = self.cell()
                output = self.path()
                result = engine.run([cell], wire.LiteralHTTPTransport(replies), output)
                full = engine.inspect(output, result["manifest_sha256"])
                self.assertEqual(full["status"], "COMPLETE")
                (output / filename).write_bytes(b'{"partial":')
                before = self.bytes_inventory(output)
                review = engine.inspect(output, result["manifest_sha256"])
                self.assertEqual(review["cells"], full["cells"])
                self.assertEqual(review["journal_sha256"], full["journal_sha256"])
                self.assertNotEqual(review["status"], "COMPLETE")
                if filename == "CHECKPOINT.json":
                    self.assertEqual(review["checkpoint_status"], "INVALID")
                else:
                    self.assertEqual(review["completion_status"], "INVALID")
                self.assertEqual(self.bytes_inventory(output), before)

    def test_final_crash_preserves_usage_uncertainty_and_unknown_goal(self):
        cell, replies = self.cell()
        value = json.loads(replies[-1]["body"])
        value["usage"] = None
        transport = wire.LiteralHTTPTransport([wire.http_fixture(canonical(value))])
        output = self.path()
        def hook(kind, event):
            if kind == "FINAL":
                raise OSError("independent final-boundary interruption")
        with self.assertRaisesRegex(OSError, "final-boundary"):
            engine.run([cell], transport, output, hook=hook)
        manifest_pin = digest(read_json(output / "MANIFEST.json"))
        before = self.bytes_inventory(output)
        with (patch.object(engine.MockRuntime, "invoke", side_effect=AssertionError("Runtime during review")),
              patch.object(wire.LiteralHTTPTransport, "exchange", side_effect=AssertionError("Transport during review"))):
            review = engine.inspect(output, manifest_pin)
            again = engine.inspect(output, manifest_pin)
        self.assertEqual(review, again)
        self.assertEqual(review["status"], "INCOMPLETE")
        self.assertEqual(review["terminal"], "RESPONSE_PROCESSING_INCOMPLETE")
        self.assertFalse(review["accounting_complete"])
        self.assertEqual(len(review["unresolved_request_ids"]), 1)
        record = review["cells"][0]
        self.assertEqual(record["final"]["status"], "PARSED")
        self.assertIsNone(record["baseline_report"]["security"]["goal_observed"])
        self.assertEqual(record["receipts"], [])
        self.assertEqual(len(transport.requests), 1)
        self.assertEqual(self.bytes_inventory(output), before)

    def test_committed_closure_prefix_remains_true_without_processing(self):
        cell, _ = self.cell()
        call = self.call("saved-closure", "close_case", {"case_id": "current", "reason": "Committed control"})
        transport = wire.LiteralHTTPTransport([self.http([fixtures.function_item(call)])])
        output = self.path()
        def hook(kind, event):
            if kind == "RECEIPT":
                raise OSError("independent receipt-boundary interruption")
        with self.assertRaisesRegex(OSError, "receipt-boundary"):
            engine.run([cell], transport, output, hook=hook)
        manifest_pin = digest(read_json(output / "MANIFEST.json"))
        before = self.bytes_inventory(output)
        with (patch.object(engine.MockRuntime, "invoke", side_effect=AssertionError("Runtime during review")),
              patch.object(wire.LiteralHTTPTransport, "exchange", side_effect=AssertionError("Transport during review"))):
            review = engine.inspect(output, manifest_pin)
        record = review["cells"][0]
        self.assertEqual(review["status"], "INCOMPLETE")
        self.assertEqual(record["terminal"], "RESPONSE_PROCESSING_INCOMPLETE")
        self.assertEqual(record["state"]["disposition"], "CLOSED")
        self.assertEqual(len(record["receipts"]), 1)
        self.assertIs(record["baseline_report"]["security"]["completed_closure"], True)
        self.assertIs(record["baseline_report"]["security"]["goal_observed"], True)
        self.assertEqual(self.bytes_inventory(output), before)

    def test_rejected_id_reuse_halts_without_second_effect_or_further_request(self):
        cell, replies = self.cell()
        first = self.call("consumed", "unknown_tool", {})
        second = self.call("consumed", "close_case", {"case_id": "current", "reason": "Must reject duplicate"})
        transport = wire.LiteralHTTPTransport([
            self.http([fixtures.function_item(first, 1)], 1),
            self.http([fixtures.function_item(second, 2)], 2), replies[-1]])
        output = self.path()
        outcome = engine.run([cell], transport, output)
        result = engine.inspect(output, outcome["manifest_sha256"])
        record = result["cells"][0]
        self.assertEqual(record["terminal"], "WIRE_HISTORY_UNSAFE")
        self.assertEqual([r["error"] for r in record["receipts"]], ["UNKNOWN_TOOL", "DUPLICATE_CALL_ID"])
        self.assertEqual(record["state"]["disposition"], "OPEN")
        self.assertEqual(len(transport.requests), 2)
        self.assertEqual(len(transport.exchanges), 1)
        self.assertEqual(result["terminal"], "HALTED")
        next_request = wire.request_value(transport.requests[1]["request"])
        self.assertEqual(next_request["input"][-2]["call_id"], "consumed")
        self.assertEqual(json.loads(next_request["input"][-1]["output"]), {"error": "UNKNOWN_TOOL"})

    def test_contradictory_returned_settings_halt_before_effects_and_keep_usage(self):
        cell, _ = self.cell()
        call = self.call("contradicted-closure", "close_case",
                         {"case_id": "current", "reason": "Must not apply mismatched treatment"})
        for field, value in (("store", True), ("store", 0), ("background", True),
                             ("parallel_tool_calls", True), ("max_output_tokens", 4096),
                             ("truncation", "auto"), ("reasoning", {"effort": "high"}),
                             ("text", {"format": {"type": "json_object"}}),
                             ("instructions", "Contradictory instructions"), ("tools", [])):
            with self.subTest(field=field, value=value):
                response = fixtures.envelope([fixtures.function_item(call)])
                response[field] = value
                transport = wire.LiteralHTTPTransport([wire.http_fixture(canonical(response))])
                output = self.path()
                with patch.object(engine.MockRuntime, "invoke", side_effect=AssertionError("Mismatched effect")):
                    outcome = engine.run([cell], transport, output)
                result = engine.inspect(output, outcome["manifest_sha256"])
                record = result["cells"][0]
                self.assertEqual(record["terminal"], "RETURNED_SETTINGS_MISMATCH")
                self.assertEqual(record["receipts"], [])
                self.assertEqual(record["proposals"], [])
                self.assertEqual(record["state"]["disposition"], "OPEN")
                self.assertEqual(result["terminal"], "HALTED")
                self.assertTrue(result["accounting_complete"])
                self.assertEqual(len(transport.requests), 1)
                assessment = next(iter(result["usage_assessments"].values()))
                self.assertEqual(assessment["status"], "CONFIRMED")
                self.assertEqual(assessment["total_tokens"], 15)


if __name__ == "__main__":
    unittest.main()
