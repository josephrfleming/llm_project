import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from evidence_first_soc.collision_inventory_v1._capture import _capture_owned
from evidence_first_soc.collision_inventory_v1._evidence_store import (
    _DIR_FLAGS,
    _EvidenceStore,
    _PersistenceRefused,
)


HERE = Path(__file__).resolve().parent


class CaptureTests(unittest.TestCase):
    def capture(self, mode, *args, cap=524288, remaining=16777216, wait=4):
        start = time.monotonic()
        child = subprocess.Popen(
            [sys.executable, "-I", "-B", str(HERE / "inert_child.py"), mode, *map(str, args)],
            env={"LANG": "C", "LC_ALL": "C"}, cwd=HERE, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True, start_new_session=True,
        )
        try:
            return _capture_owned(
                child, started=start, deadline=start + wait + 5,
                response_cap=cap, remaining_bytes=remaining,
            )
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=1)

    def test_separate_streams_and_status(self):
        result = self.capture("streams")
        self.assertEqual((result.stdout.prefix, result.stderr.prefix), (b"out", b"err"))
        self.assertEqual(result.status, "COMPLETED")
        self.assertFalse(result.parser_eligible)
        result = self.capture("exit")
        self.assertEqual(result.returncode, 13)
        self.assertFalse(result.parser_eligible)

    def test_caps_and_full_digest(self):
        for cap in (131072, 524288):
            for excess in (0, 1):
                with self.subTest(cap=cap, excess=excess):
                    result = self.capture("bytes", cap + excess, cap=cap)
                    receipt = result.stdout.receipt()
                    self.assertEqual(receipt["captured_bytes"], cap)
                    self.assertEqual(receipt["captured_sha256"], hashlib.sha256(b"x" * cap).hexdigest())
                    self.assertEqual(receipt["full_bytes"], None if excess else cap)
                    self.assertEqual(result.parser_eligible, not excess)

    def test_shared_remaining_allowance(self):
        result = self.capture("streams", remaining=5)
        self.assertEqual(len(result.stdout.prefix) + len(result.stderr.prefix), 5)
        self.assertFalse(result.parser_eligible)

    def test_force_and_descendant_pipes(self):
        result = self.capture("force", wait=0.5)
        self.assertEqual(result.stdout.prefix, b"ready")
        self.assertEqual(result.termination_requests, ("SIGTERM", "SIGKILL"))
        self.assertEqual(result.returncode, -9)
        self.assertEqual(result.status, "TERMINATION_UNCERTAIN")
        result = self.capture("descendant", wait=0.5)
        self.assertIn("SIGTERM", result.termination_requests)
        self.assertEqual(result.status, "TERMINATION_UNCERTAIN")
        self.assertFalse(result.parser_eligible)


class StoreTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix=".test-store-", dir=HERE)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.parent = os.open(self.root, _DIR_FLAGS)
        self.addCleanup(os.close, self.parent)

    def test_verified_write_and_finalize(self):
        with _EvidenceStore(self.parent, "attempt") as store:
            store.write("stdout", b"bytes")
            store.write("stderr", b"")
            store.finalize(("stdout", "stderr"))
            root = self.root / "attempt"
            manifest = json.loads((root / "manifest.json").read_bytes())
            self.assertEqual(manifest["files"], store.inventory)
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
            for artifact in root.iterdir():
                self.assertEqual(stat.S_IMODE(artifact.stat().st_mode), 0o600)
            with self.assertRaises(_PersistenceRefused):
                store.write("another", b"bytes")

    def test_collisions_fail_closed(self):
        (self.root / "symlink").symlink_to(self.root)
        with self.assertRaises(_PersistenceRefused):
            _EvidenceStore(self.parent, "symlink")
        with _EvidenceStore(self.parent, "attempt") as store:
            with self.assertRaises(_PersistenceRefused):
                _EvidenceStore(self.parent, "attempt")
            os.mkfifo(self.root / "attempt" / "stdout")
            with self.assertRaises(_PersistenceRefused):
                store.write("stdout", b"bytes")
            self.assertTrue(stat.S_ISFIFO((self.root / "attempt" / "stdout").stat().st_mode))

    def test_injected_durability_faults(self):
        for index, (operation, behavior) in enumerate((
            ("write", {"side_effect": OSError("injected")}),
            ("write", {"return_value": 1}),
            ("fsync", {"side_effect": OSError("injected")}),
            ("fsync", {"side_effect": [None, OSError("directory fsync")]}),
            ("read", {"side_effect": OSError("injected")}),
            ("read", {"return_value": b""}),
            ("read", {"side_effect": [b"xxxxx", b""]}),
        )):
            with self.subTest(index=index, operation=operation):
                with _EvidenceStore(self.parent, f"attempt-{index}") as store:
                    with patch(f"os.{operation}", **behavior), self.assertRaises(_PersistenceRefused):
                        store.write("stdout", b"bytes")
                    with self.assertRaises(_PersistenceRefused):
                        store.finalize(("stdout",))

    def test_manifest_coverage_mismatch(self):
        with _EvidenceStore(self.parent, "attempt") as store:
            store.write("stdout", b"bytes")
            with self.assertRaises(_PersistenceRefused):
                store.finalize(("stdout", "stderr"))
            self.assertFalse((self.root / "attempt" / "manifest.json").exists())
