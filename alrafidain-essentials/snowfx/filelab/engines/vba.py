"""Engine 23: extract and decompress VBA source (MS-OVBA 2.4.1) and report what it does. Never runs it."""
import io
import re

from ..engine import FileEngine, Inconclusive, Unsupported, finding
from .core import data, engine, kind, zipped

END = 0xFFFFFFFA


def streams(d):
    u = lambda i, n=4: int.from_bytes(d[i:i + n], "little")
    size = 1 << u(30, 2)
    if size not in (512, 4096) or u(44) > 109:
        raise Inconclusive("unsupported compound document layout")
    fat = []
    for f in range(u(44)):
        start = (u(76 + 4 * f) + 1) * size
        fat += [u(i) for i in range(start, min(start + size, len(d)), 4)]

    def chain(first, table, read):
        out, seen, s = [], set(), first
        while s < END:
            if s in seen or s >= len(table) or len(seen) > 20000:
                raise Inconclusive("damaged sector chain")
            seen.add(s)
            out.append(read(s))
            s = table[s]
        return b"".join(out)

    sector = lambda s: d[(s + 1) * size:(s + 2) * size]
    directory = chain(u(48), fat, sector)
    entries = [directory[i:i + 128] for i in range(0, len(directory), 128)]
    word = lambda e, i: int.from_bytes(e[i:i + 4], "little")
    mini_raw = chain(u(60), fat, sector) if u(64) else b""
    mini = [int.from_bytes(mini_raw[i:i + 4], "little") for i in range(0, len(mini_raw), 4)]
    box = chain(word(entries[0], 116), fat, sector) if mini else b""
    for e in entries:
        if len(e) == 128 and e[66] == 2:
            n, length = int.from_bytes(e[64:66], "little"), word(e, 120)
            if length < 4096:
                body = chain(word(e, 116), mini, lambda s: box[s * 64:s * 64 + 64])
            else:
                body = chain(word(e, 116), fat, sector)
            yield e[:max(n - 2, 0)].decode("utf-16le", "replace"), body[:length]


def decompress(raw, limit=2 * 2**20):
    out, pos = bytearray(), 1
    while pos + 2 <= len(raw):
        header = int.from_bytes(raw[pos:pos + 2], "little")
        if (header >> 12) & 7 != 3:
            break
        end, pos, first = pos + (header & 0x0FFF) + 3, pos + 2, len(out)
        if not header >> 15:
            out += raw[pos:pos + 4096]
            pos = end
        while pos < min(end, len(raw)):
            flags, pos = raw[pos], pos + 1
            for bit in range(8):
                if pos >= min(end, len(raw)):
                    break
                if not flags >> bit & 1:
                    out.append(raw[pos])
                    pos += 1
                    continue
                token, pos = int.from_bytes(raw[pos:pos + 2], "little"), pos + 2
                done = len(out) - first
                bits = max((done - 1).bit_length(), 4)
                length, back = (token & (0xFFFF >> bits)) + 3, (token >> (16 - bits)) + 1
                if back > done:
                    raise Inconclusive("damaged compressed macro")
                for _ in range(length):
                    out.append(out[-back])
        if len(out) > limit:
            raise Inconclusive("macro source larger than the limit")
    return bytes(out)


TABLE = (("vba_autoexec", "medium", "Macro runs by itself", r"\b(AutoOpen|Auto_Open|Document_Open|Workbook_Open)\b"),
         ("vba_execute", "high", "Macro can start programs", r"\b(Shell|WScript\.Shell|ShellExecute)\b"),
         ("vba_download", "high", "Macro can download content", r"\b(URLDownloadToFile|XMLHTTP|WinHttp)\w*"))


@engine(23, "vba", "VBA macro source")
class Vba(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            k = kind(d)
            blobs = [bytes(d)] if k == "ole2" else []
        if k == "zip":
            with zipped(path) as z:
                for i in z.infolist():
                    if i.filename.lower().endswith("vbaproject.bin"):
                        if i.file_size > 20 * 2**20:
                            raise Inconclusive("oversized VBA project")
                        blobs.append(z.read(i))
        if not blobs:
            raise Unsupported("no compound document or VBA project")
        out = []
        for blob in blobs:
            for name, body in streams(blob):
                m = re.search(rb"\x01[\x00-\xff][\xb0-\xbf]\x00Attribut", body)
                if not m:
                    continue
                source = decompress(body[m.start():]).decode("latin-1")
                out.append(finding("vba_source", "info", "Macro module decoded", module=name,
                                   lines=source.count("\n") + 1))
                for code, sev, title, rx in TABLE:
                    hit = re.search(rx, source, re.I)
                    if hit:
                        line = source[source.rfind("\n", 0, hit.start()) + 1:].split("\n")[0].strip()
                        out.append(finding(code, sev, title, module=name, line=line[:300]))
        return out
