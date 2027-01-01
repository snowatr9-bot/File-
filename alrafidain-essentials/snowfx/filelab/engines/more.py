"""Integrity, document, script, data, mail and hash engines. Standard library only, read-only."""
import base64
import email
import hashlib
import json
import os
import pathlib
import re
import sqlite3
import zipfile
import zlib
from email import policy

from ..engine import FileEngine, Inconclusive, Unsupported, finding
from .core import RUNNABLE, data, engine, ext, kind, zipped

TEXT_LIMIT = 10 * 2**20


def text_of(path, *exts):
    if exts and ext(path) not in exts:
        raise Unsupported("not this file type")
    if os.path.getsize(path) > TEXT_LIMIT:
        raise Inconclusive("text file larger than 10 MB")
    with open(path, "rb") as fh:
        raw = fh.read()
    return raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")


def rules(text, table):
    return [finding(code, sev, title) for code, sev, title, rx in table if re.search(rx, text, re.I | re.M)]


@engine(3, "integrity", "Header and footer integrity")
class Integrity(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            if kind(d) != "png":
                raise Unsupported("chunk checks cover PNG only")
            i = 8
            while i + 12 <= len(d):
                n = int.from_bytes(d[i:i + 4], "big")
                if i + 12 + n > len(d):
                    break
                if zlib.crc32(d[i + 4:i + 8 + n]) != int.from_bytes(d[i + 8 + n:i + 12 + n], "big"):
                    return [finding("bad_crc", "medium", "Chunk checksum mismatch", offset=i)]
                if d[i + 4:i + 8] == b"IEND":
                    return []
                i += 12 + n
        return [finding("truncated", "medium", "File structure is truncated")]


@engine(10, "encoded", "Encoded payloads")
class Encoded(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            for n, m in enumerate(re.finditer(rb"[A-Za-z0-9+/]{40,8000}={0,2}", d)):
                if n >= 2000:
                    raise Inconclusive("too many encoded-looking blocks")
                s = m.group()
                if base64.b64decode(s[:len(s) // 4 * 4]).startswith((b"MZ", b"\x7fELF")):
                    return [finding("encoded_program", "high", "Base64-encoded program", offset=m.start())]
        return []


@engine(20, "pdf_revisions", "PDF revision history")
class PdfRevisions(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            if kind(d) != "pdf":
                raise Unsupported("not a PDF")
            n = sum(1 for _ in re.finditer(rb"%%EOF", d))
        return [finding("revisions", "info", "Saved revisions (linearized files also show two)", count=n)]


@engine(21, "ooxml", "Office package structure")
class Ooxml(FileEngine):
    def analyze(self, path):
        if ext(path) not in ("docx", "docm", "xlsx", "xlsm", "pptx", "pptm"):
            raise Unsupported("not an Office package")
        with zipped(path) as z:
            names = z.namelist()
            out = [] if "[Content_Types].xml" in names else [finding("invalid", "medium", "Not a valid package")]
            if any(n.lower().endswith("vbaproject.bin") for n in names):
                out.append(finding("macro", "high" if ext(path).endswith("x") else "medium", "Contains a VBA project"))
            for n in [n for n in names if n.endswith(".rels")][:200]:
                if z.getinfo(n).file_size > TEXT_LIMIT:
                    raise Inconclusive("oversized relationship part")
                if re.search(rb'attachedTemplate[^>]*TargetMode="External"|oleObject[^>]*TargetMode="External"', z.read(n)):
                    out.append(finding("external", "high", "Loads a template or object from outside", part=n))
        return out


@engine(32, "script", "Script analysis")
class Script(FileEngine):
    def analyze(self, path):
        return rules(text_of(path, "ps1", "bat", "cmd", "vbs", "js", "hta"), (
            ("encoded_cmd", "high", "Encoded PowerShell command", r"powershell[^\n]*\s-e(nc|ncodedcommand)?\s"),
            ("download_run", "high", "Downloads and runs content",
             r"(downloadstring|invoke-webrequest|\biwr\b)[^\n]*\|\s*(iex|invoke-expression)|iex[^\n]*downloadstring"),
            ("shadow", "high", "Deletes backup copies", r"vssadmin[^\n]*delete\s+shadows"),
            ("eval", "medium", "Runs text as code", r"\b(eval|execute|invoke-expression|iex)\b"),
            ("shell", "medium", "Starts a system shell object", r"wscript\.shell|shell\.application")))


@engine(34, "lnk", "Windows shortcut")
class Lnk(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            if d[:4] != b"L\x00\x00\x00":
                raise Unsupported("not a shortcut")
            blob = bytes(d[:1 << 20]).replace(b"\x00", b"").lower()
        hit = [w.decode() for w in (b"powershell", b"cmd.exe", b"mshta", b"rundll32", b"wscript") if w in blob]
        return [finding("interpreter", "high", "Shortcut launches a command interpreter", names=", ".join(hit))] if hit else []


@engine(35, "csv", "CSV formula injection")
class Csv(FileEngine):
    def analyze(self, path):
        return rules(text_of(path, "csv", "tsv"), (
            ("formula", "medium", "Cell may run as a formula", r"(^|[,;\t])\"?([=@]|[+\-][A-Za-z])"),))


@engine(36, "structured", "JSON, XML and YAML safety")
class Structured(FileEngine):
    def analyze(self, path):
        t = text_of(path, "json", "xml", "yaml", "yml")
        if ext(path) == "json":
            try:
                json.loads(t.lstrip("\ufeff"))
            except (ValueError, RecursionError):
                return [finding("invalid_json", "low", "JSON does not parse")]
            return []
        return rules(t, (("entity", "medium", "XML entity declaration", r"<!ENTITY"),
                         ("yaml_tag", "high", "YAML tag that can construct program objects", r"!!python/")))


@engine(37, "config", "Configuration and autorun files")
class Config(FileEngine):
    def analyze(self, path):
        return rules(text_of(path, "inf", "reg", "ini", "cfg", "conf"), (
            ("autorun", "high", "Autorun launches a program", r"^\s*(open|shellexecute)\s*="),
            ("run_key", "high", "Adds a start-up entry", r"\\CurrentVersion\\Run(Once)?\]"),
            ("secret", "low", "Possible stored password", r"^\s*(password|passwd|secret|api_?key)\s*[=:]\s*\S+")))


@engine(38, "sqlite", "SQLite database")
class Sqlite(FileEngine):
    def analyze(self, path):
        with data(path) as d:
            if kind(d) != "sqlite":
                raise Unsupported("not an SQLite database")
            free = int.from_bytes(d[36:40], "big")
        db = sqlite3.connect(pathlib.Path(path).absolute().as_uri() + "?mode=ro&immutable=1", uri=True)
        try:
            rows = db.execute("SELECT type, count(*) FROM sqlite_master GROUP BY type").fetchall()
        finally:
            db.close()
        out = [finding("schema", "info", "Database objects", **{k: v for k, v in rows})]
        if free:
            out.append(finding("free_pages", "low", "Free pages may hold deleted records", pages=free))
        return out


@engine(39, "email", "Email message")
class Email(FileEngine):
    def analyze(self, path):
        if ext(path) != "eml":
            raise Unsupported("EML only; Outlook MSG is not parsed")
        msg = email.message_from_string(text_of(path), policy=policy.default)
        domain = lambda h: str(msg.get(h, "")).rsplit("@", 1)[-1].strip(" >").lower()
        out = []
        if msg.get("Reply-To") and domain("Reply-To") != domain("From"):
            out.append(finding("reply_to", "medium", "Reply address differs from sender"))
        for part in msg.walk():
            name = part.get_filename()
            if name and re.search(rf"\.({RUNNABLE})$", name, re.I):
                out.append(finding("runnable_attachment", "high", "Runnable attachment", name=name[:300]))
        return out


@engine(43, "known_hash", "Known-bad hash list")
class KnownHash(FileEngine):
    config: dict = {}

    def analyze(self, path):
        if not self.config.get("list"):
            raise Unsupported("no hash list is loaded")
        with open(path, "rb") as fh:
            digest = hashlib.file_digest(fh, "sha256").hexdigest()
        with open(self.config["list"], encoding="utf-8") as fh:
            if any(line[:64].lower() == digest for line in fh):
                return [finding("known_bad", "high", "Hash is on your known-bad list", sha256=digest)]
        return []


@engine(44, "hashes", "Cryptographic hashes")
class Hashes(FileEngine):
    def analyze(self, path):
        out = {}
        with open(path, "rb") as fh:
            for name in ("md5", "sha1", "sha256", "sha512"):
                fh.seek(0)
                out[name] = hashlib.file_digest(fh, name).hexdigest()
        return [finding("digests", "info", "File digests", **out)]
