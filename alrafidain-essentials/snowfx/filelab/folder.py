"""Engines 48-50 compare files with each other, so they run after the per-file pass (byte hashing only)."""
import hashlib
import os
import re

DOCS = ("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx")
RUN = ("exe", "scr", "com", "bat", "cmd", "ps1", "vbs", "js", "hta", "lnk")


def _add(record, number, ident, name, code, severity, title, **evidence):
    record["engines"].append({"engine": ident, "number": number, "name": name, "version": "1.0",
                              "status": "completed", "error": None, "seconds": 0.0, "findings": [
                                  {"code": code, "severity": severity, "title": title, "detail": "",
                                   "evidence": evidence}]})


def _chunks(path):
    with open(path, "rb") as fh:
        raw = fh.read(5 * 2**20 + 1)
    if len(raw) > 5 * 2**20:
        return set()
    return {hashlib.blake2b(m.group(), digest_size=8).digest()
            for m in re.finditer(rb"[\s\S]{1,255}?(?:\n|\x00|\Z)|[\s\S]{256}", raw) if m.group()}


def analyse(pairs, cancel):
    """pairs: (real path, record) for files that were analysed."""
    by_hash, by_dir, prints = {}, {}, []
    for path, record in pairs:
        by_hash.setdefault(record["sha256"], []).append(record)
        by_dir.setdefault(os.path.dirname(path), []).append(record)
    for group in by_hash.values():
        if len(group) > 1 and group[0]["size"]:
            for r in group:
                _add(r, 49, "duplicates", "Exact duplicates", "duplicate", "info", "Identical copy exists",
                     copies=len(group) - 1)
    for group in by_dir.values():
        ext = [r["path"].rsplit(".", 1)[-1].lower() for r in group]
        runnable = [r for r, e in zip(group, ext) if e in RUN]
        if len(runnable) == 1 and sum(e in DOCS for e in ext) >= 5:
            _add(runnable[0], 48, "folder", "Folder structure", "lone_program", "low",
                 "Single program among many documents")
    for path, record in pairs[:2000]:
        if cancel.is_set():
            return
        try:
            mine = _chunks(path)
        except OSError:
            continue
        if len(mine) < 8:
            continue
        for other, theirs in prints:
            if other["sha256"] != record["sha256"] and len(mine & theirs) >= 0.7 * len(mine | theirs):
                _add(record, 50, "similarity", "Similar files", "similar", "info", "Closely resembles another file",
                     other=other["path"])
                break
        prints.append((record, mine))
