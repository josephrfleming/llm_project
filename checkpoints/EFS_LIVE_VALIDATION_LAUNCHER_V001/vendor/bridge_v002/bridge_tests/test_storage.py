"""Focused offline controls for actual unbuffered storage boundaries."""
import errno
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import unittest
from unittest.mock import patch
import uuid

from efs_bridge import storage as s


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.run = s.new_run_directory(s.SCRATCH / ("storage-" + uuid.uuid4().hex))
        self.extra_links = []

    def tearDown(self):
        for path in self.extra_links:
            if path.is_symlink():
                path.unlink()
        shutil.rmtree(self.run)

    def journal(self):
        return s.Journal(self.run / "JOURNAL.jsonl", "test-run")

    def test_canonical_utf8_and_strict_json_values(self):
        self.assertEqual(s.canonical({"z": "é", "a": [False, None, 1]}),
                         '{"a":[false,null,1],"z":"é"}'.encode("utf-8"))
        self.assertEqual(s.digest({"b": 2, "a": 1}),
                         hashlib.sha256(b'{"a":1,"b":2}').hexdigest())
        for value in ({1: "key"}, {"value": float("nan")}, {"value": float("inf")}, (1, 2),
                      {"surrogate": "\ud800"}):
            with self.subTest(value_type=type(value).__name__), self.assertRaises(s.StorageError):
                s.canonical(value)
        for index, raw in enumerate((b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":1e999}')):
            path = self.run / ("invalid-" + str(index) + ".json")
            path.write_bytes(raw)
            with self.assertRaises(s.StorageError):
                s.read_json(path)

    def test_json_is_exclusive_and_path_restrictions_prevent_writes(self):
        path = self.run / "record.json"
        s.write_json(path, {"value": 1})
        self.assertEqual(s.read_json(path), {"value": 1})
        with self.assertRaises(FileExistsError):
            s.write_json(path, {"value": 2})
        self.assertEqual(s.read_json(path), {"value": 1})
        with self.assertRaises(FileExistsError):
            s.new_run_directory(self.run)
        with self.assertRaises(s.StorageError):
            s.new_run_directory(self.run / "nested")
        with self.assertRaises(s.StorageError):
            s.write_json(s.ROOT / "forbidden-storage-test.json", {})
        with self.assertRaises(s.StorageError):
            s.write_json(s.SCRATCH / "not-inside-run.json", {})
        with self.assertRaises(s.StorageError):
            s.read_bytes(Path("relative"))

    def test_real_symlink_files_and_ancestors_and_hardlinks_are_rejected(self):
        target = self.run / "target.json"
        s.write_json(target, {"preserve": True})
        link = self.run / "link.json"
        link.symlink_to(target)
        with self.assertRaises(s.StorageError):
            s.read_json(link)
        with self.assertRaises(FileExistsError):
            s.write_json(link, {})
        with self.assertRaises(FileExistsError):
            s.Journal(link, "test-run")
        real_dir = self.run / "real"
        real_dir.mkdir()
        parent_link = self.run / "linked-parent"
        parent_link.symlink_to(real_dir, target_is_directory=True)
        with self.assertRaises(s.StorageError):
            s.write_json(parent_link / "never.json", {})
        self.assertFalse((real_dir / "never.json").exists())
        run_link = s.SCRATCH / ("storage-link-" + uuid.uuid4().hex)
        self.extra_links.append(run_link)
        run_link.symlink_to(self.run, target_is_directory=True)
        with self.assertRaises(FileExistsError):
            s.new_run_directory(run_link)
        with self.assertRaises(s.StorageError):
            s.write_json(run_link / "never.json", {})
        hardlink = self.run / "hardlink.json"
        os.link(target, hardlink)
        with self.assertRaises(s.StorageError):
            s.read_bytes(hardlink)
        self.assertEqual(target.read_bytes(), b'{"preserve":true}\n')

    def test_lf_chain_roundtrip_and_partial_tail_preserve_original_bytes(self):
        journal = self.journal()
        one = journal.append("START", {"value": 1})
        two = journal.append("END", {"value": 2})
        self.assertEqual(journal.sequence, 2)
        self.assertEqual(journal.previous, two["sha256"])
        journal.close()
        journal.close()
        path = self.run / "JOURNAL.jsonl"
        complete = path.read_bytes()
        result = s.read_journal(path, "test-run")
        self.assertEqual(result["events"], [one, two])
        self.assertFalse(result["incomplete_tail"])
        self.assertEqual(result["tail_bytes"], 0)
        path.write_bytes(complete + b'{"kind":"IN\rTENT"')
        before = path.read_bytes()
        result = s.read_journal(path, "test-run")
        self.assertEqual(result["events"], [one, two])
        self.assertTrue(result["incomplete_tail"])
        self.assertEqual(result["tail_bytes"], len(b'{"kind":"IN\rTENT"'))
        self.assertEqual(result["byte_sha256"], hashlib.sha256(before).hexdigest())
        self.assertEqual(path.read_bytes(), before)

    def test_complete_cr_corruption_and_empty_records_are_fatal(self):
        journal = self.journal()
        journal.append("START", {})
        journal.append("END", {})
        journal.close()
        path = self.run / "JOURNAL.jsonl"
        original = path.read_bytes()
        for broken in (original.replace(b'"kind":"START"', b'"kind":"STA\rRT"'),
                       original + b"\n"):
            path.write_bytes(broken)
            with self.assertRaises(s.StorageError):
                s.read_journal(path, "test-run")
            self.assertEqual(path.read_bytes(), broken)
        whitespace = original.replace(b'"kind":', b'\r"kind":')
        path.write_bytes(whitespace)
        self.assertEqual(len(s.read_journal(path, "test-run")["events"]), 2)

    def test_forged_sequence_identity_and_hash_are_rejected(self):
        journal = self.journal()
        first = journal.append("START", {})
        second = journal.append("END", {})
        journal.close()
        path = self.run / "JOURNAL.jsonl"
        for field, value, rehash in (("sequence", True, True), ("sequence", 0, True),
                                     ("run_id", "another-run", True),
                                     ("previous_sha256", "1" * 64, True),
                                     ("sha256", "1" * 64, False)):
            with self.subTest(field=field, value=value):
                altered = json.loads(s.canonical(second))
                altered[field] = value
                if rehash:
                    altered["sha256"] = s.digest({k: v for k, v in altered.items() if k != "sha256"})
                raw = s.canonical(first) + b"\n" + s.canonical(altered) + b"\n"
                path.write_bytes(raw)
                with self.assertRaises(s.StorageError):
                    s.read_journal(path, "test-run")
                self.assertEqual(path.read_bytes(), raw)

    def test_file_event_and_event_count_bounds(self):
        too_large = self.run / "too-large"
        with too_large.open("wb") as stream:
            stream.truncate(s.MAX_JOURNAL + 1)
        with self.assertRaisesRegex(s.StorageError, "ARTIFACT_SIZE"):
            s.read_bytes(too_large)
        journal = self.journal()
        with self.assertRaisesRegex(s.StorageError, "JOURNAL_EVENT_SIZE"):
            journal.append("OVERSIZE", {"payload": "x" * s.MAX_EVENT})
        self.assertTrue(journal.failed)
        self.assertIsNone(journal.fd)
        self.assertEqual((self.run / "JOURNAL.jsonl").read_bytes(), b"")
        bounded = s.Journal(self.run / "bounded.jsonl", "test-run")
        # Exercise the exact boundary without thousands of disk syncs.
        bounded.sequence = s.MAX_EVENTS
        with self.assertRaisesRegex(s.StorageError, "JOURNAL_EVENT_LIMIT"):
            bounded.append("END", {})
        self.assertTrue(bounded.failed)

    def test_short_writes_are_completed_before_fsync(self):
        journal = self.journal()
        real_write = os.write
        writes = []
        def short(fd, raw):
            count = real_write(fd, raw[:7])
            writes.append(count)
            return count
        with patch.object(s.os, "write", side_effect=short):
            event = journal.append("START", {"payload": "bounded"})
        journal.close()
        self.assertGreater(len(writes), 1)
        self.assertEqual(s.read_journal(self.run / "JOURNAL.jsonl", "test-run")["events"], [event])

    def test_partial_write_failure_poisoned_writer_preserves_tail(self):
        journal = self.journal()
        real_write = os.write
        writes = []
        def failing(fd, raw):
            if not writes:
                writes.append(True)
                return real_write(fd, raw[:19])
            raise OSError(errno.ENOSPC, "synthetic disk full")
        with patch.object(s.os, "write", side_effect=failing):
            with self.assertRaises(OSError):
                journal.append("START", {})
        self.assertTrue(journal.failed)
        self.assertIsNone(journal.fd)
        self.assertEqual(journal.sequence, 0)
        self.assertEqual(journal.previous, s.ZERO_HASH)
        path = self.run / "JOURNAL.jsonl"
        original = path.read_bytes()
        with self.assertRaisesRegex(s.StorageError, "JOURNAL_POISONED"):
            journal.append("END", {})
        result = s.read_journal(path, "test-run")
        self.assertEqual(result["events"], [])
        self.assertEqual(result["tail_bytes"], 19)
        self.assertEqual(path.read_bytes(), original)

    def test_fsync_failure_leaves_visible_record_but_poisoned_writer(self):
        journal = self.journal()
        with patch.object(s.os, "fsync", side_effect=OSError(errno.EIO, "synthetic fsync")):
            with self.assertRaises(OSError):
                journal.append("START", {})
        self.assertTrue(journal.failed)
        self.assertIsNone(journal.fd)
        self.assertEqual(journal.sequence, 0)
        result = s.read_journal(self.run / "JOURNAL.jsonl", "test-run")
        self.assertEqual(len(result["events"]), 1)
        self.assertFalse(result["incomplete_tail"])
        with self.assertRaisesRegex(s.StorageError, "JOURNAL_POISONED"):
            journal.append("END", {})

    def test_parent_directory_fsync_failure_retains_created_file(self):
        real_fsync = os.fsync
        def fail_directory(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.EIO, "synthetic directory fsync")
            return real_fsync(fd)
        path = self.run / "directory-fault.jsonl"
        with patch.object(s.os, "fsync", side_effect=fail_directory):
            with self.assertRaisesRegex(OSError, "directory fsync"):
                s.Journal(path, "test-run")
        self.assertEqual(path.read_bytes(), b"")
        with self.assertRaises(FileExistsError):
            s.Journal(path, "test-run")


if __name__ == "__main__":
    unittest.main()
