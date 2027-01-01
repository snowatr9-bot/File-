import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(os.path.dirname(HERE))]

import fl_test_engines as E  # noqa: E402
from snowfx.filelab.engine import FILE_REGISTRY, load_all  # noqa: E402
from snowfx.filelab.limits import Limits  # noqa: E402
from snowfx.filelab.scanner import export_json, scan  # noqa: E402
from snowfx.filelab.storage import load_scan, save_scan  # noqa: E402


class Scan(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = self.base / "in"
        (self.root / "a" / "b").mkdir(parents=True)
        (self.root / "one.txt").write_bytes(b"one")
        (self.root / "a" / "b" / "two.bin").write_bytes(b"two!")
        (self.root / "a" / "empty").write_bytes(b"")

    def tearDown(self):
        self.tmp.cleanup()

    def names(self, report):
        return {Path(f["path"]).name: f for f in report["files"]}

    def test_no_engine_means_not_analysed(self):
        r = scan([str(self.root)], engines=[])
        self.assertEqual(r["summary"]["by_status"], {"not_analysed": 3})
        self.assertEqual({f["assessment"] for f in r["files"]}, {"insufficient_evidence"})

    def test_recursive_folder_and_multiple_files(self):
        extra = self.base / "x.dat"
        extra.write_bytes(b"x")
        seen = []
        r = scan([str(self.root), str(extra), str(extra)], engines=[E.Size()], progress=seen.append)
        self.assertEqual(r["summary"]["by_status"], {"analysed": 4})
        self.assertEqual(self.names(r)["two.bin"]["engines"][0]["findings"][0]["evidence"]["bytes"], 4)
        self.assertEqual(seen[-1], {"stage": "finished", "files_done": 4, "files_total": 4})

    def test_failed_engine_marks_file_incomplete(self):
        r = scan([str(self.root / "one.txt")], engines=[E.Size(), E.Raises()])
        self.assertEqual(r["files"][0]["status"], "incomplete")

    def test_limits_are_reported_not_silent(self):
        r = scan([str(self.root)], limits=Limits(max_file_bytes=3))
        self.assertIn("size limit", self.names(r)["two.bin"]["note"])
        r = scan([str(self.root)], limits=Limits(max_files=1))
        self.assertIn("incomplete", r["files"][-1]["note"])
        r = scan([str(self.root)], limits=Limits(max_depth=1))
        self.assertIn("depth", self.names(r)["a"]["note"])

    def test_links_are_not_followed(self):
        try:
            os.symlink(self.base, self.root / "loop", target_is_directory=True)
        except OSError:
            self.skipTest("cannot create symlinks here")
        r = scan([str(self.root)])
        self.assertEqual(self.names(r)["loop"]["status"], "skipped")
        self.assertEqual(r["summary"]["listed"], 4)

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_junction_is_not_followed(self):
        import _winapi
        _winapi.CreateJunction(str(self.root / "a"), str(self.root / "junction"))
        r = scan([str(self.root)])
        self.assertEqual(self.names(r)["junction"]["status"], "skipped")

    def test_missing_path(self):
        self.assertEqual(scan([str(self.base / "nope")])["files"][0]["status"], "skipped")

    def test_cancel(self):
        cancel = threading.Event()

        def progress(p):
            if p.get("engine") == "Sleeps":
                threading.Timer(0.5, cancel.set).start()

        r = scan([str(self.root)], engines=[E.Sleeps()], progress=progress, cancel=cancel)
        self.assertEqual(r["state"], "cancelled")
        self.assertEqual([f["status"] for f in r["files"]], ["cancelled"])

    def test_change_during_scan_discards_results(self):
        target = self.root / "one.txt"

        def progress(p):
            if p.get("engine") == "Size":
                target.write_bytes(b"different")

        f = scan([str(target)], engines=[E.Size()], progress=progress)["files"][0]
        self.assertEqual((f["status"], f["engines"]), ("changed_during_scan", []))

    def test_export_refuses_originals_and_overwrite(self):
        r = scan([str(self.root)])
        for bad in (self.root / "report.json", self.root / "one.txt"):
            with self.assertRaises(ValueError):
                export_json(r, str(bad), [str(self.root)])
        out = self.base / "report.json"
        export_json(r, str(out), [str(self.root)])
        self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["scan_id"], r["scan_id"])
        with self.assertRaises(FileExistsError):
            export_json(r, str(out), [str(self.root)])

    def test_migration_and_history(self):
        from snowfx.evidence.store import Store
        store = Store(str(self.base / "data"))
        uid = store.create_user("analyst1", "correct-horse-battery", "analyst")
        r = scan([str(self.root)], engines=[])
        save_scan(store.conn, r, uid)
        self.assertEqual(load_scan(store.conn, r["scan_id"], uid), r)
        with self.assertRaises(KeyError):
            load_scan(store.conn, r["scan_id"], uid + 1)
        with store.conn() as c:
            self.assertEqual(c.execute("SELECT MAX(version) FROM schema_version").fetchone()[0], 3)
        Store(str(self.base / "data"))      # reopening does not re-apply migrations


if __name__ == "__main__":
    unittest.main()
