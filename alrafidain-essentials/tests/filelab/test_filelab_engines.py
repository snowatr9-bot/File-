import io
import os
import pathlib
import re
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from snowfx.filelab.engine import load_all  # noqa: E402
from snowfx.filelab.scanner import scan  # noqa: E402


class Engines(unittest.TestCase):
    def run_file(self, name, content=None, make=None, status="analysed"):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, name)
            if make:
                make(path)
            else:
                with open(path, "wb") as fh:
                    fh.write(content)
            record = scan([path])["files"][0]
        codes = {(r["engine"], f["code"]) for r in record["engines"] for f in r["findings"]}
        self.assertEqual(record["status"], status, record)
        return codes, record["assessment"]

    def test_registry(self):
        self.assertEqual(len(load_all()), 39)

    def test_plain_text_is_not_cleared(self):
        codes, verdict = self.run_file("a.txt", b"hello")
        self.assertEqual(verdict, "insufficient_evidence")
        self.assertEqual(codes, {("signature", "type"), ("entropy", "entropy"), ("hashes", "digests")})

    def test_disguised_executable(self):
        codes, verdict = self.run_file("invoice.pdf.exe", b"MZ" + bytes(100))
        self.assertIn(("filename", "double_ext"), codes)
        codes, verdict = self.run_file("photo.txt", b"MZ" + bytes(100))
        self.assertIn(("extension", "disguised"), codes)
        self.assertEqual(verdict, "suspicious")

    def test_pdf(self):
        codes, _ = self.run_file("a.pdf", b"%PDF-1.7 /OpenAction /JavaScript http://example.test/x\n%%EOF\nEXTRA")
        for expected in (("pdf_active", "javascript"), ("appended", "appended"), ("urls", "url")):
            self.assertIn(expected, codes)

    def test_zip(self):
        def make(p):
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("../evil.txt", "x")
        codes, verdict = self.run_file("a.zip", make=make)
        self.assertIn(("unsafe_entries", "traversal"), codes)
        self.assertNotIn(("appended", "appended"), codes)
        self.assertEqual(verdict, "suspicious")

    def test_text_formats(self):
        cases = (("a.ps1", b"powershell -enc AAAA", "script", "encoded_cmd"),
                 ("a.csv", b"name,=cmd()", "csv", "formula"),
                 ("a.json", b"{bad", "structured", "invalid_json"),
                 ("a.yaml", b"x: !!python/object:os.system", "structured", "yaml_tag"),
                 ("autorun.inf", b"[autorun]\nopen=x.exe", "config", "autorun"),
                 ("a.lnk", b"L\0\0\0" + "powershell".encode("utf-16le"), "lnk", "interpreter"),
                 ("a.eml", b"From: a@one.test\nReply-To: b@two.test\n\nhi", "email", "reply_to"),
                 ("b.txt", b"TVqQ" + b"A" * 60, "encoded", "encoded_program"),
                 ("a.png", b"\x89PNG\r\n\x1a\n\0\0", "integrity", "truncated"))
        for name, content, engine_id, code in cases:
            with self.subTest(name):
                self.assertIn((engine_id, code), self.run_file(name, content)[0])

    def test_office_and_sqlite(self):
        def office(p):
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("[Content_Types].xml", "<x/>")
                z.writestr("word/vbaProject.bin", "x")

        def database(p):
            import sqlite3
            db = sqlite3.connect(p)
            db.execute("create table t(x)")
            db.commit()
            db.close()

        self.assertIn(("ooxml", "macro"), self.run_file("a.docx", make=office, status="incomplete")[0])
        self.assertIn(("sqlite", "schema"), self.run_file("a.sqlite", make=database)[0])

    def test_binary_engines(self):
        pe = bytearray(512)
        pe[:2], pe[60:64], pe[64:68] = b"MZ", (64).to_bytes(4, "little"), b"PE\0\0"
        pe[70:72] = (1).to_bytes(2, "little")
        pe[124:128] = (0xA0000000).to_bytes(4, "little")
        cases = (("a.exe", bytes(pe), "pe_sections", "write_exec"),
                 ("b.bin", b"junk" + bytes(pe), "carving", "embedded_program"),
                 ("a.rtf", b"{\\rtf1 \\objupdate}", "rtf", "auto_update"),
                 ("a.pdf", b"%PDF-1.7\nstartxref\n999\n%%EOF", "pdf_structure", "bad_xref"),
                 ("k.txt", b"-----BEGIN PRIVATE KEY-----", "secrets", "private_key"),
                 ("a.ttf", b"nonsense-font-data", "font", "bad_tables"))
        for name, content, engine_id, code in cases:
            with self.subTest(name):
                self.assertIn((engine_id, code), self.run_file(name, content)[0])

    def test_folder_engines_and_filtering(self):
        with tempfile.TemporaryDirectory() as tmp:
            body = b"".join(b"line %d\n" % i for i in range(100))
            for name, content in (("a", body), ("b", body), ("c", body + b"more\n")):
                with open(os.path.join(tmp, name), "wb") as fh:
                    fh.write(content)
            files = scan([tmp])["files"]
        ran = [{r["engine"] for r in f["engines"]} for f in files]
        self.assertIn("duplicates", ran[0])
        self.assertIn("similarity", ran[2])
        self.assertNotIn("pdf_active", ran[0])

    def test_every_finding_code_has_arabic(self):
        root = pathlib.Path(__file__).resolve().parents[2]
        source = "".join(p.read_text(encoding="utf-8") for p in (root / "snowfx/filelab").rglob("*.py"))
        codes = set(re.findall(r'finding\("(\w+)"', source))
        codes |= {c.lower() for c in re.findall(r'"(\w+)", "(?:info|low|medium|high)"', source)}
        codes |= {"private_key", "aws_key", "signature", "heuristic"}
        arabic = set(re.findall(r"(\w+): \"", (root / "web/js/filelab_ar.js").read_text(encoding="utf-8")))
        self.assertEqual(codes - arabic, set())

    def test_nested_and_dde(self):
        def nested(p):
            inner = io.BytesIO()
            with zipfile.ZipFile(inner, "w") as z:
                z.writestr("run.exe", b"MZ")
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("inner.zip", inner.getvalue())

        def dde(p):
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("[Content_Types].xml", "<x/>")
                z.writestr("word/document.xml", "<w:instrText> DDEAUTO cmd </w:instrText>")

        self.assertIn(("nested", "nested_program"), self.run_file("n.zip", make=nested)[0])
        self.assertIn(("dde", "dde"), self.run_file("a.docx", make=dde)[0])

    def test_compound_document(self):
        u = lambda v, n=4: v.to_bytes(n, "little")
        head = bytearray(512)
        head[:8], head[30:32], head[44:48], head[48:52] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", u(9, 2), u(1), u(1)
        fat = (u(0xFFFFFFFD) + u(0xFFFFFFFE)).ljust(512, b"\xff")
        name = "VBA".encode("utf-16le")
        entry = (name.ljust(64, b"\0") + u(len(name) + 2, 2)).ljust(128, b"\0")
        codes = self.run_file("a.doc", bytes(head) + fat + entry.ljust(512, b"\0"))[0]
        self.assertIn(("ole2", "vba_project"), codes)

    def test_pe_imports(self):
        u = lambda v, n=4: v.to_bytes(n, "little")
        d = bytearray(2048)

        def put(at, b):
            d[at:at + len(b)] = b

        put(0, b"MZ"); put(60, u(64)); put(64, b"PE\0\0"); put(70, u(1, 2)); put(84, u(224, 2))
        put(88, u(0x10B, 2)); put(88 + 104, u(0x1000))
        put(312 + 12, u(0x1000)); put(312 + 16, u(0x400)); put(312 + 20, u(0x400))   # one section
        put(0x400, u(0x1100) + u(0) + u(0) + u(0x1080) + u(0x1100))
        put(0x480, b"KERNEL32.dll\0")
        for i, fn in enumerate((b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread")):
            put(0x500 + 4 * i, u(0x1200 + 64 * i)); put(0x600 + 64 * i + 2, fn)
        self.assertIn(("pe_imports", "injection"), self.run_file("a.exe", bytes(d))[0])

    def test_vba_source_is_decoded(self):
        u = lambda v, n=4: v.to_bytes(n, "little")
        src = b'Attribute VB_Name = "M"\nSub AutoOpen()\nShell "calc"\nEnd Sub\n'
        packed = b"".join(b"\0" + src[i:i + 8] for i in range(0, len(src), 8))
        stream = (b"\x01" + u(0xB000 | (len(packed) - 1), 2) + packed).ljust(4096, b"\0")
        head = bytearray(512)
        head[:8], head[30:32], head[44:48], head[48:52] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", u(9, 2), u(1), u(1)
        chain = [0xFFFFFFFD, 0xFFFFFFFE] + list(range(3, 10)) + [0xFFFFFFFE]
        fat = b"".join(map(u, chain)).ljust(512, b"\xff")

        def entry(name, kind_, start, size):
            raw = name.encode("utf-16le")
            e = bytearray(128)
            e[:len(raw)], e[64:66], e[66] = raw, u(len(raw) + 2, 2), kind_
            e[116:120], e[120:124] = u(start), u(size)
            return bytes(e)

        directory = (entry("Root Entry", 5, 0xFFFFFFFE, 0) + entry("Module1", 2, 2, 4096)).ljust(512, b"\0")
        codes, verdict = self.run_file("m.doc", bytes(head) + fat + directory + stream)
        self.assertIn(("vba", "vba_autoexec"), codes)
        self.assertIn(("vba", "vba_execute"), codes)
        self.assertEqual(verdict, "suspicious")

    def test_damaged_zip(self):
        def make(p):
            with open(p, "wb") as fh:
                fh.write(b"PK\x03\x04broken")
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "b.zip"); make(p)
            record = scan([p])["files"][0]
        self.assertIn(record["assessment"], ("inconclusive", "insufficient_evidence"))


if __name__ == "__main__":
    unittest.main()
