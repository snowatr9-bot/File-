"""Metadata, nested archive, compound file, DDE and import-table engines. Bounded, read-only."""
import io
import re
import zipfile

from ..engine import FileEngine, Inconclusive, Unsupported, finding
from .core import RUNNABLE, data, engine, ext, kind, zipped

PART = 5 * 2**20


def part(z, name):
    if z.getinfo(name).file_size > PART:
        raise Inconclusive(f"oversized document part: {name[:100]}")
    return z.read(name)


@engine(13, "metadata", "Document metadata")
class Metadata(FileEngine):
    def analyze(self, path):
        found = {}
        with data(path) as d:
            k = kind(d)
            if k == "pdf":
                for key in ("Author", "Creator", "Producer", "CreationDate", "ModDate"):
                    m = re.search(rb"/" + key.encode() + rb"\s*\(([^()\\]{0,300})\)", d)
                    if m:
                        found[key] = m[1].decode("latin-1")
        if k == "zip":
            with zipped(path) as z:
                if "docProps/core.xml" in z.namelist():
                    xml = part(z, "docProps/core.xml").decode("utf-8", "replace")
                    for key in ("creator", "lastModifiedBy", "created", "modified"):
                        m = re.search(rf"<[\w]+:{key}\b[^>]*>([^<]{{1,300}})<", xml)
                        if m:
                            found[key] = m[1]
        if k not in ("pdf", "zip"):
            raise Unsupported("reads PDF and Office metadata")
        out = [finding("metadata", "info", "Recorded metadata", **found)] if found else []
        if found.get("created", "") > found.get("modified", "~"):
            out.append(finding("date_order", "low", "Modified date is earlier than created date",
                               created=found["created"], modified=found["modified"]))
        return out


@engine(16, "nested", "Nested archive inspection")
class Nested(FileEngine):
    def analyze(self, path):
        out, budget = [], [200 * 2**20, 5000]          # expanded bytes, entries

        def look(z, trail, depth):
            for i in z.infolist():
                budget[1] -= 1
                name = trail + i.filename
                if budget[1] < 0 or len(out) >= 200:
                    raise Inconclusive("archive has too many entries to inspect fully")
                if i.is_dir():
                    continue
                if i.flag_bits & 1:
                    out.append(finding("not_inspected", "low", "Nested content could not be inspected",
                                       entry=name[:500], reason="encrypted"))
                    continue
                with z.open(i) as fh:
                    head = fh.read(4)
                    if depth and (head[:2] == b"MZ" or re.search(rf"\.({RUNNABLE})$", i.filename, re.I)):
                        out.append(finding("nested_program", "medium", "Program or script inside a nested archive",
                                           entry=name[:500], depth=depth))
                    if head != b"PK\x03\x04":
                        continue
                    if depth >= 5 or i.file_size > min(50 * 2**20, budget[0]):
                        out.append(finding("not_inspected", "low", "Nested content could not be inspected",
                                           entry=name[:500], reason="depth or size limit"))
                        continue
                    budget[0] -= i.file_size
                    body = head + fh.read()
                try:
                    with zipfile.ZipFile(io.BytesIO(body)) as inner:
                        look(inner, name + "/", depth + 1)
                except (zipfile.BadZipFile, NotImplementedError):
                    out.append(finding("not_inspected", "low", "Nested content could not be inspected",
                                       entry=name[:500], reason="damaged or unsupported"))

        with zipped(path) as z:
            look(z, "", 0)
        return out


@engine(22, "ole2", "Legacy compound document structure")
class Ole2(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            if kind(d) != "ole2":
                raise Unsupported("not a compound document")
            u = lambda i, n=4: int.from_bytes(d[i:i + n], "little")
            shift, fats = u(30, 2), u(44)
            if shift not in (9, 12):
                return [finding("bad_headers", "medium", "Program headers are invalid", sector_shift=shift)]
            if fats > 109:
                raise Inconclusive("very large compound document")
            size, table = 1 << shift, []
            for f in range(fats):
                start = (u(76 + 4 * f) + 1) * size
                table += [u(i) for i in range(start, min(start + size, len(d)), 4)]
            names, sector, seen = [], u(48), set()
            while sector < 0xFFFFFFFA:
                if sector in seen or sector >= len(table) or len(seen) > 1000:
                    return [finding("damaged", "medium", "Directory chain is damaged", sector=sector)]
                seen.add(sector)
                for e in range((sector + 1) * size, (sector + 2) * size, 128):
                    n = u(e + 64, 2)
                    if 2 <= n <= 64:
                        names.append(d[e:e + n - 2].decode("utf-16le", "replace"))
                sector = table[sector]
        out = [finding("streams", "info", "Internal streams", count=len(names), names=", ".join(names[:60])[:2000])]
        for code, sev, title, hit in (
                ("vba_project", "medium", "Contains a VBA project", {"VBA", "_VBA_PROJECT", "_VBA_PROJECT_CUR"}),
                ("encrypted_document", "low", "Encrypted document, content not analysed", {"EncryptedPackage"}),
                ("embedded_object", "medium", "Carries an embedded package", {"\x01Ole10Native"})):
            if hit & set(names):
                out.append(finding(code, sev, title, stream=", ".join(sorted(hit & set(names)))))
        return out


@engine(24, "dde", "Office data-exchange links")
class Dde(FileEngine):
    def analyze(self, path):
        if ext(path) not in ("docx", "docm", "xlsx", "xlsm"):
            raise Unsupported("not a Word or Excel package")
        out = []
        with zipped(path) as z:
            for n in [n for n in z.namelist() if n.endswith(".xml")][:500]:
                m = re.search(rb"(instrText[^>]*>\s*DDE(AUTO)?\b|instr=\"\s*DDE|<ddeLink\b)[^<]{0,200}", part(z, n))
                if m:
                    out.append(finding("dde", "high", "Document can start a program through DDE", part=n,
                                       text=m[0].decode("utf-8", "replace")[:300]))
        return out


@engine(27, "pe_imports", "PE imported functions")
class PeImports(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            u = lambda i, n=4: int.from_bytes(d[i:i + n], "little")
            off = u(60)
            if kind(d) != "pe" or d[off:off + 4] != b"PE\x00\x00":
                raise Unsupported("not a Windows program")
            opt, wide = off + 24, u(off + 24, 2) == 0x20B
            first = opt + u(off + 20, 2)
            secs = [(u(s + 12), u(s + 16), u(s + 20)) for s in
                    range(first, first + 40 * min(u(off + 6, 2), 96), 40)]

            def at(rva):
                for va, size, raw in secs:
                    if va <= rva < va + size:
                        return raw + rva - va
                raise Inconclusive("import table points outside the file")

            def text(i):
                return d[i:i + 200].split(b"\x00")[0].decode("ascii", "replace")

            rva = u(opt + (120 if wide else 104))
            dlls, funcs, width = [], set(), 8 if wide else 4
            if rva:
                for e in range(at(rva), at(rva) + 20 * 200, 20):
                    if not u(e + 12):
                        break
                    dlls.append(text(at(u(e + 12))))
                    t = at(u(e) or u(e + 16))
                    for slot in range(t, t + width * 2000, width):
                        v = u(slot, width)
                        if not v or len(funcs) >= 5000:
                            break
                        if not v >> (width * 8 - 1):
                            funcs.add(text(at(v) + 2))
        out = [finding("imports", "info", "Imported libraries", libraries=", ".join(dlls)[:2000],
                       functions=len(funcs))]
        inject = {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"}
        if inject <= funcs:
            out.append(finding("injection", "high", "Imports used to inject code into other processes",
                               functions=", ".join(sorted(inject))))
        keys = funcs & {"GetAsyncKeyState", "SetWindowsHookExA", "SetWindowsHookExW"}
        if keys:
            out.append(finding("input_capture", "medium", "Imports that can observe keyboard input",
                               functions=", ".join(sorted(keys))))
        return out
