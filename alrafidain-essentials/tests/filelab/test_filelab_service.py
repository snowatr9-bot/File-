import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from snowfx.evidence.store import Store  # noqa: E402
from snowfx.filelab.service import Service, safe_relative  # noqa: E402


class Batches(unittest.TestCase):
    def test_names_cannot_escape(self):
        self.assertEqual(safe_relative("../../a/./b.txt"), os.path.join("a", "b.txt"))
        self.assertEqual(safe_relative("C:\\x\\nul.txt"), os.path.join("C_", "x", "_nul.txt"))
        with self.assertRaises(ValueError):
            safe_relative("../..")

    def test_scan_owner_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(tmp)
            uid = store.create_user("analyst1", "correct-horse-battery", "analyst")
            service = Service(store.conn)
            bid = service.create(uid)
            path, batch = service.target(bid, uid, "dir/invoice.pdf.exe")
            with open(path, "wb") as fh:
                fh.write(b"MZ123")
            with self.assertRaises(KeyError):
                service.get(bid, uid + 1)
            service.start(bid, uid).join(120)
            self.assertEqual(batch["state"], "done", batch["progress"])
            record = batch["report"]["files"][0]
            self.assertEqual((record["path"], record["assessment"]),
                             (os.path.join("dir", "invoice.pdf.exe"), "suspicious"))
            self.assertFalse(os.path.exists(batch["dir"]))


if __name__ == "__main__":
    unittest.main()
