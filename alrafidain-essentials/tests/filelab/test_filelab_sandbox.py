import json
import os
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(os.path.dirname(HERE))]

import fl_test_engines as E  # noqa: E402
from snowfx.filelab.limits import Limits  # noqa: E402
from snowfx.filelab.protocol import ProtocolError, parse_reply  # noqa: E402
from snowfx.filelab.sandbox import run_engine  # noqa: E402


class Sandbox(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "عينة sample.bin")
        with open(self.path, "wb") as fh:
            fh.write(b"12345")

    def tearDown(self):
        self.tmp.cleanup()

    def run_one(self, engine, cancel=None, **limits):
        return run_engine(engine(), self.path, Limits(**limits), cancel)

    def unchanged(self):
        with open(self.path, "rb") as fh:
            self.assertEqual(fh.read(), b"12345")

    def test_result_round_trip_with_unicode_path(self):
        r = self.run_one(E.Size)
        self.assertEqual(r["status"], "completed", r)
        self.assertEqual(r["findings"][0]["evidence"], {"bytes": 5})

    def test_unsupported(self):
        self.assertEqual(self.run_one(E.Refuses)["status"], "unsupported")

    def test_exception_is_reported_without_its_message(self):
        r = self.run_one(E.Raises)
        self.assertEqual((r["status"], r["error"]), ("failed", "ValueError"))

    def test_wall_clock_timeout(self):
        self.assertEqual(self.run_one(E.Sleeps, engine_timeout_s=2)["status"], "timeout")

    def test_cpu_limit(self):
        r = self.run_one(E.Spins, engine_cpu_s=1, engine_timeout_s=30)
        self.assertEqual(r["status"], "crashed", r)

    def test_memory_limit(self):
        r = self.run_one(E.Hog, engine_memory_mb=300)
        self.assertIn(r["status"], ("limit_exceeded", "crashed"), r)

    def test_crash(self):
        self.assertEqual(self.run_one(E.Dies)["status"], "crashed")

    def test_invalid_reply_is_rejected(self):
        r = self.run_one(E.Forges)
        self.assertEqual((r["status"], r["findings"]), ("protocol_error", []))

    def test_oversized_reply(self):
        self.assertEqual(self.run_one(E.Floods, max_result_bytes=100_000)["status"], "limit_exceeded")

    def test_cannot_write_or_delete_the_original(self):
        for engine in (E.Writes, E.Deletes):
            r = self.run_one(engine)
            self.assertEqual((r["status"], r["error"]), ("failed", "PermissionError"), r)
        self.unchanged()

    def test_python_level_network_and_process_block(self):
        for engine in (E.Connects, E.Spawns):
            self.assertEqual(self.run_one(engine)["error"], "PermissionError")

    def test_parent_environment_not_inherited(self):
        os.environ["FILELAB_SECRET"] = "x"
        try:
            self.assertFalse(self.run_one(E.Environment)["findings"][0]["evidence"]["leaked"])
        finally:
            del os.environ["FILELAB_SECRET"]

    def test_cancel_running_worker(self):
        cancel = threading.Event()
        threading.Timer(1.0, cancel.set).start()
        r = self.run_one(E.Sleeps, cancel)
        self.assertEqual(r["status"], "cancelled")
        self.assertLess(r["seconds"], 15)

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_worker_runs_at_low_integrity(self):
        r = self.run_one(E.Integrity)
        self.assertEqual(r["status"], "completed", r)
        self.assertEqual(r["findings"][0]["evidence"]["rid"], 0x1000)


class Protocol(unittest.TestCase):
    GOOD = {"protocol": 1, "request_id": "r", "engine": "e", "version": "1", "status": "completed",
            "findings": [], "error": None}

    def test_accepts_valid(self):
        self.assertEqual(parse_reply(json.dumps(self.GOOD).encode(), "r", "e", "1")["status"], "completed")

    def test_rejects_hostile_replies(self):
        bad = [b"", b"\x80\x04K\x01.", b"[" * 200_000, b"NaN",
               json.dumps({**self.GOOD, "request_id": "other"}).encode(),
               json.dumps({**self.GOOD, "extra": 1}).encode(),
               json.dumps({**self.GOOD, "status": "clean"}).encode(),
               json.dumps({**self.GOOD, "findings": [{"code": "x"}]}).encode()]
        for raw in bad:
            with self.subTest(raw=raw[:40]), self.assertRaises(ProtocolError):
                parse_reply(raw, "r", "e", "1")


if __name__ == "__main__":
    unittest.main()
