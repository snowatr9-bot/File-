"""Polyglot, embedded, PDF structure, RTF, executable, secret, font and timestamp engines."""
import math
import re
import time
from collections import Counter

from ..engine import FileEngine, finding
from .core import data, engine, kind, zipped


def pe_sections(d):
    """(characteristics, raw offset, raw size) per section, or None when headers are broken."""
    off = int.from_bytes(d[60:64], "little")
    if d[off:off + 4] != b"PE\x00\x00":
        return None
    count = int.from_bytes(d[off + 6:off + 8], "little")
    table = off + 24 + int.from_bytes(d[off + 20:off + 22], "little")
    if count > 96 or table + 40 * count > len(d):
        return None
    u = lambda i: int.from_bytes(d[i:i + 4], "little")
    return [(u(s + 36), u(s + 20), u(s + 16)) for s in range(table, table + 40 * count, 40)]


@engine(4, "polyglot", "Polyglot structure")
class Polyglot(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            k = kind(d)
            if k != "zip" and d.rfind(b"PK\x05\x06", max(0, len(d) - 65557)) >= 0:
                return [finding("also_zip", "medium", "File is also readable as a ZIP archive", primary=str(k))]
            if k and k != "pdf" and d.find(b"%PDF-", 1, 1024) >= 0:
                return [finding("also_pdf", "medium", "File also carries a PDF header", primary=k)]
        return []


@engine(9, "carving", "Embedded program carving")
class Carving(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            for m in re.finditer(rb"MZ", d):
                i = m.start()
                off = int.from_bytes(d[i + 60:i + 64], "little")
                if i and 64 <= off < 4096 and d[i + off:i + off + 4] == b"PE\x00\x00":
                    return [finding("embedded_program", "medium", "Windows program inside the file", offset=i)]
        return []


@engine(18, "pdf_structure", "PDF cross-reference structure")
class PdfStructure(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            i = d.rfind(b"startxref")
            m = re.match(rb"startxref\s+(\d{1,12})", d[i:i + 40]) if i >= 0 else None
            if m and re.match(rb"\s*(xref|\d+\s+\d+\s+obj)", d[int(m[1]):int(m[1]) + 40]):
                return []
        return [finding("bad_xref", "low", "Cross-reference pointer is missing or wrong")]


@engine(25, "rtf", "RTF embedded objects")
class Rtf(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            return [finding(code, sev, title) for code, sev, title, word in (
                ("object", "medium", "RTF carries an embedded object", rb"\\objdata"),
                ("auto_update", "high", "RTF object updates itself on opening", rb"\\objupdate"))
                if re.search(word, d)]


@engine(26, "pe_structure", "PE structure")
class PeStructure(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            sections = pe_sections(d)
            if sections is None:
                return [finding("bad_headers", "medium", "Program headers are invalid")]
            if any(off + size > len(d) for _, off, size in sections if size):
                return [finding("truncated", "medium", "A section extends beyond the file")]
        return []


@engine(28, "pe_sections", "PE sections and packing")
class PeSections(FileEngine):
    def analyze(self, path):
        out = []
        with data(path) as d:
            for n, (flags, off, size) in enumerate(pe_sections(d) or []):
                if flags & 0x20000000 and flags & 0x80000000:
                    out.append(finding("write_exec", "medium", "Section is writable and executable", section=n))
                block = d[off:off + min(size, 8 * 2**20)]
                if len(block) > 4096:
                    h = -sum(c / len(block) * math.log2(c / len(block)) for c in Counter(block).values())
                    if h > 7.2:
                        out.append(finding("packed", "medium", "Section looks compressed or encrypted", section=n))
        return out


@engine(30, "elf", "ELF program headers")
class Elf(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            wide, order = d[4:5] == b"\x02", "big" if d[5:6] == b"\x02" else "little"
            u = lambda i, n: int.from_bytes(d[i:i + n], order)
            start = u(32, 8) if wide else u(28, 4)
            size, count = u(54 if wide else 42, 2), u(56 if wide else 44, 2)
            if not size or start + size * count > len(d):
                return [finding("bad_headers", "medium", "Program header table is invalid")]
            for s in range(start, start + size * count, size):
                if u(s, 4) == 1 and u(s + (4 if wide else 24), 4) & 3 == 3:
                    return [finding("write_exec", "medium", "Loadable segment is writable and executable")]
        return []


@engine(33, "secrets", "Embedded keys and credentials")
class Secrets(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            return [finding(code, "medium", title) for code, title, rx in (
                ("private_key", "Private key block", rb"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
                ("aws_key", "Cloud access key identifier", rb"\bAKIA[0-9A-Z]{16}\b")) if re.search(rx, d)]


@engine(40, "font", "Font table directory")
class Font(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            n = int.from_bytes(d[4:6], "big")
            ok = d[:4] in (b"\x00\x01\x00\x00", b"OTTO") and 0 < n < 200 and 12 + 16 * n <= len(d)
            for i in range(12, 12 + 16 * n, 16) if ok else ():
                ok = ok and int.from_bytes(d[i + 8:i + 12], "big") + int.from_bytes(d[i + 12:i + 16], "big") <= len(d)
        return [] if ok else [finding("bad_tables", "medium", "Font tables are invalid or out of bounds")]


@engine(47, "timestamps", "Embedded timestamps")
class Timestamps(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            k = kind(d)
            if k == "pe":
                off = int.from_bytes(d[60:64], "little")
                late = int.from_bytes(d[off + 8:off + 12], "little") > time.time() + 86400
        if k == "zip":
            with zipped(path) as z:
                limit = time.gmtime(time.time() + 172800)[:6]
                late = any(i.date_time > limit for i in z.infolist())
        return [finding("future", "low", "Embedded date is in the future")] if late else []
