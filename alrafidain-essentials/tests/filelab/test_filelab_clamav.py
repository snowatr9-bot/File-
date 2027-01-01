"""Uses a FAKE clamscan script: tests launching, parsing and assessment, not ClamAV itself."""
import os
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from snowfx.filelab.scanner import scan  # noqa: E402

FAKE = f"""#!{sys.executable}
import sys
if "--version" in sys.argv:
    print("FAKE 0/0"); sys.exit(0)
listing = [a.split("=", 1)[1] for a in sys.argv if a.startswith("--file-list=")][0]
for p in open(listing).read().splitlines():
    if p.endswith("bad"): print(p + ": Test.Signature FOUND")
    elif p.endswith("locked"): print(p + ": Heuristics.Encrypted.Zip FOUND")
    elif not p.endswith("silent"): print(p + ": OK")
"""


@unittest.skipIf(os.name == "nt", "the fake scanner is a script")
class ClamAdapter(unittest.TestCase):
    def test_results(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as tools:
            exe = os.path.join(tools, "clamscan")
            with open(exe, "w") as fh:
                fh.write(FAKE)
            os.chmod(exe, stat.S_IRWXU)
            for name in ("bad", "good", "locked", "silent"):
                with open(os.path.join(tmp, name), "w") as fh:
                    fh.write(name)
            files = {os.path.basename(f["path"]): f for f in scan([tmp], clamav=(exe, tools))["files"]}
        self.assertEqual(files["bad"]["assessment"], "suspicious")
        hit = files["bad"]["engines"][-1]["findings"][0]
        self.assertEqual(hit["title"], "Detected by ClamAV — Single Source")
        self.assertEqual(hit["evidence"]["signature"], "Test.Signature")
        self.assertEqual(files["good"]["assessment"], "insufficient_evidence")   # no YARA rules
        self.assertEqual(files["locked"]["assessment"], "inconclusive")
        self.assertEqual(files["silent"]["assessment"], "inconclusive")

    def test_missing_scanner_is_never_clean(self):
        with tempfile.NamedTemporaryFile() as fh:
            record = scan([fh.name], clamav=("/nonexistent/clamscan", "/nonexistent"))["files"][0]
        self.assertEqual(record["assessment"], "inconclusive")


if __name__ == "__main__":
    unittest.main()
