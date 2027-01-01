"""First nine engines. Standard library only, read-only; run inside the worker."""
import math
import mmap
import os
import re
import zipfile
from collections import Counter
from contextlib import contextmanager

from ..engine import FileEngine, Unsupported, finding, register

SIGS = ((b"MZ", "pe"), (b"\x7fELF", "elf"), (b"%PDF-", "pdf"), (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"),
        (b"Rar!\x1a\x07", "rar"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"SQLite format 3\x00", "sqlite"),
        (b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpeg"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2"))
EXT = {"exe": "pe", "dll": "pe", "sys": "pe", "scr": "pe", "pdf": "pdf", "zip": "zip", "docx": "zip",
       "xlsx": "zip", "pptx": "zip", "jar": "zip", "apk": "zip", "rar": "rar", "7z": "7z", "doc": "ole2",
       "xls": "ole2", "ppt": "ole2", "msg": "ole2", "png": "png", "jpg": "jpeg", "jpeg": "jpeg", "sqlite": "sqlite"}
RUNNABLE = "exe|dll|scr|com|bat|cmd|ps1|vbs|js|hta|lnk|msi"


@contextmanager
def data(path):
    with open(path, "rb") as fh:
        if os.fstat(fh.fileno()).st_size == 0:
            yield b""
            return
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as m:
            yield m


def kind(d):
    head = d[:16]
    return next((k for sig, k in SIGS if head.startswith(sig)), None)


def ext(path):
    return path.rsplit(".", 1)[-1].lower() if "." in os.path.basename(path) else ""


def zipped(path):
    with data(path) as d:
        if kind(d) != "zip":
            raise Unsupported("not a ZIP container")
    return zipfile.ZipFile(path)


def engine(number, ident, name):
    def wrap(cls):
        cls.number, cls.id, cls.name, cls.version = number, ident, name, "1.0"
        return register(cls)
    return wrap


@engine(1, "signature", "Signature identification")
class Signature(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            return [finding("type", "info", "Identified type", type=kind(d) or "unknown")]


@engine(2, "extension", "Extension mismatch")
class Extension(FileEngine):
    def analyze(self, path):
        want = EXT.get(ext(path))
        with data(path) as d:
            got = kind(d)
        if got in ("pe", "elf") and want != got:
            return [finding("disguised", "high", "Executable content under another extension", extension=ext(path))]
        if want and len_ok(path) and want != got:
            return [finding("mismatch", "medium", "Content does not match extension", expected=want, found=str(got))]
        return []


def len_ok(path):
    return os.path.getsize(path) > 0


@engine(5, "appended", "Appended data")
class Appended(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            k = kind(d)
            if k == "png":
                i, tail = d.find(b"IEND\xaeB`\x82"), 8
            elif k == "pdf":
                i, tail = d.rfind(b"%%EOF"), 5
            elif k == "zip":
                i = d.rfind(b"PK\x05\x06")
                tail = 22 + int.from_bytes(d[i + 20:i + 22], "little") if i >= 0 else 0
            else:
                raise Unsupported("checks PNG, PDF and ZIP only")
            if i < 0:
                return [finding("no_end", "medium", "End marker missing")]
            extra = d[i + tail:]
            if extra.strip(b"\r\n \x00"):
                return [finding("appended", "medium", "Data after the end of the format", offset=i + tail,
                                bytes=len(extra))]
        return []


@engine(6, "entropy", "Entropy")
class Entropy(FileEngine):
    def analyze(self, path):
        counts = Counter()
        with data(path) as d:
            n, k = len(d), kind(d)
            for i in range(0, n, 1 << 20):
                counts.update(d[i:i + (1 << 20)])
        if not n:
            raise Unsupported("empty file")
        h = -sum(c / n * math.log2(c / n) for c in counts.values())
        odd = h > 7.9 and n > 65536 and k not in ("zip", "rar", "7z", "png", "jpeg", "pdf")
        return [finding("entropy", "low" if odd else "info", "High entropy" if odd else "Entropy",
                        bits_per_byte=round(h, 3))]


@engine(7, "urls", "URLs and addresses")
class Urls(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            seen = set()
            for m in re.finditer(rb"(?:https?|ftp)://[A-Za-z0-9._~:/?#@!$&*+,;=%-]{4,300}", d):
                seen.add(m.group().decode("ascii"))
                if len(seen) >= 50:
                    break
        return [finding("url", "info", "Address found in content", url=u) for u in sorted(seen)]


@engine(8, "filename", "Deceptive filename")
class Filename(FileEngine):
    def analyze(self, path):
        name, out = os.path.basename(path), []
        if re.search("[\u202a-\u202e\u2066-\u2069]", name):
            out.append(finding("bidi", "high", "Text-direction control character in filename"))
        if re.search(rf"\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|zip)\s*\.({RUNNABLE})$", name, re.I):
            out.append(finding("double_ext", "high", "Document-like name ending in a runnable extension"))
        return out


@engine(14, "zip_structure", "ZIP structure")
class ZipStructure(FileEngine):
    def analyze(self, path):
        try:
            with zipped(path) as z:
                items = z.infolist()
        except zipfile.BadZipFile:
            return [finding("damaged", "medium", "ZIP directory is damaged or truncated")]
        total, packed = sum(i.file_size for i in items), sum(i.compress_size for i in items)
        out = [finding("listing", "info", "Archive contents", entries=len(items), expanded_bytes=total)]
        if total > 100 * 2**20 and total > 100 * max(packed, 1):
            out.append(finding("bomb", "high", "Extreme expansion ratio", ratio=total // max(packed, 1)))
        return out


@engine(17, "unsafe_entries", "Unsafe archive entries")
class UnsafeEntries(FileEngine):
    def analyze(self, path):
        with zipped(path) as z:
            items = z.infolist()
        out = []
        for i in items[:10000]:
            n = i.filename.replace("\\", "/")
            if n.startswith("/") or ":" in n.split("/")[0] or ".." in n.split("/"):
                out.append(finding("traversal", "high", "Entry escapes the extraction folder", entry=n[:500]))
            if i.flag_bits & 1:
                out.append(finding("encrypted", "low", "Encrypted entry, content not analysed", entry=n[:500]))
        if len(items) > 10000 or len(out) > 500:
            out = out[:500] + [finding("truncated", "low", "Entry checks were cut off at a limit")]
        return out


@engine(19, "pdf_active", "PDF active content")
class PdfActive(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            if kind(d) != "pdf":
                raise Unsupported("not a PDF")
            found = [(n, s) for n, s in (("JavaScript", "medium"), ("JS", "medium"), ("Launch", "high"),
                                         ("OpenAction", "low"), ("EmbeddedFile", "medium"), ("ObjStm", "info"))
                     if re.search(rb"/" + n.encode() + rb"(?![A-Za-z])", d)]
        return [finding(n.lower(), s, f"/{n} present", "Plain-byte search; compressed objects are not opened.")
                for n, s in found]
