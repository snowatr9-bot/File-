"""Scan files and folders. Phase 0 produces no verdict: detection and consensus arrive in Phase 1."""
import hashlib
import json
import os
import stat
import threading
import uuid
from datetime import datetime, timezone

from . import folder
from .applicability import applies
from .engine import load_all
from .limits import Limits
from .sandbox import run_engines
from .walker import display, io_path, walk

LIMITATIONS = [
    "Without a ClamAV database and YARA rules nothing is reported as clean. Absence of findings does not mean a file is safe.",
    "Workers are resource-limited and, on Windows, run at low integrity; network access is not blocked by the OS.",
    "Disk images and deleted-file recovery are not part of the first release.",
]


class _Cancelled(Exception):
    pass


def _now():
    return datetime.now(timezone.utc).isoformat()


def assess(record: dict) -> str:
    results = {r["engine"]: r for r in record["engines"]}
    found = [f for r in record["engines"] for f in r["findings"]]
    clam, yara = results.get("clamav"), results.get("yara")
    exact = bool(clam) and any(f["code"] == "signature" for f in clam["findings"])
    if exact and yara and any(f["severity"] == "high" for f in yara["findings"]):
        return "confirmed_malicious"          # two independent families
    if any(f["severity"] == "high" for f in found) or any(
            r["findings"] for r in (clam, yara) if r):
        return "suspicious"
    if record["status"] in ("incomplete", "changed_during_scan", "cancelled"):
        return "inconclusive"
    ran = all(r and r["status"] == "completed" for r in (clam, yara))
    if ran and record["status"] == "analysed" and all(f["severity"] == "info" for f in found):
        return "no_threat_detected"
    return "insufficient_evidence"


def sha256_file(path: str, max_bytes: int, cancel: threading.Event) -> tuple:
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    digest, size = hashlib.sha256(), 0
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise OSError("not a regular file")
        while chunk := fh.read(1 << 20):
            if cancel.is_set():
                raise _Cancelled()
            size += len(chunk)
            if size > max_bytes:
                raise OSError("file grew beyond the size limit")
            digest.update(chunk)
    return digest.hexdigest(), size


def scan(paths, *, limits: Limits | None = None, engines=None, progress=None, cancel=None,
         clamav=None, yara_rules=None, hash_list=None) -> dict:
    limits = limits or Limits()
    cancel = cancel or threading.Event()
    engines = list(load_all().values()) if engines is None else list(engines)
    for e in engines:
        if e.id == "yara":
            e.config = {"rules": os.path.abspath(yara_rules)} if yara_rules else {}
        if e.id == "known_hash":
            e.config = {"list": os.path.abspath(hash_list)} if hash_list else {}
    roots = [io_path(p) for p in paths]
    report = {"scan_id": uuid.uuid4().hex, "phase": 0, "started_utc": _now(), "finished_utc": None,
              "state": "running", "roots": [display(r) for r in roots], "limits": limits.public(),
              "engines": [{"id": e.id, "number": e.number, "name": e.name, "version": e.version} for e in engines],
              "limitations": LIMITATIONS, "files": [], "summary": {}}

    def tell(**info):
        if progress:
            progress(info)

    entries = []
    for entry in walk(roots, limits, cancel):
        entries.append(entry)
        tell(stage="listing", files_found=len(entries))

    clam = {}
    if clamav:                                  # (clamscan path, database folder)
        tell(stage="antivirus", files_total=len(entries))
        from .clamav import scan_batch
        hashes = {}
        for e in entries:
            if not e.skipped and not cancel.is_set():
                try:
                    hashes[display(e.path)] = sha256_file(e.path, limits.max_file_bytes, cancel)[0]
                except (OSError, _Cancelled):
                    pass
        clam = scan_batch(list(hashes), *clamav, cancel)

    for index, entry in enumerate(entries):
        record = {"path": display(entry.path), "size": entry.size, "sha256": None, "status": "skipped",
                  "note": entry.skipped, "engines": []}
        if cancel.is_set():
            break
        if not entry.skipped:
            tell(stage="scanning", files_done=index, files_total=len(entries), current=record["path"], engine=None)
            try:
                record["sha256"], record["size"] = sha256_file(entry.path, limits.max_file_bytes, cancel)
                with open(entry.path, "rb") as fh:
                    head = fh.read(16)
                chosen = [e for e in engines if applies(e, os.path.basename(entry.path), head)]
                for engine in chosen:
                    tell(stage="scanning", files_done=index, files_total=len(entries), current=record["path"],
                         engine=engine.id)
                record["engines"] += run_engines(chosen, entry.path, limits, cancel)
                if clamav and record["path"] in clam:
                    record["engines"].append(clam[record["path"]])
                    if hashes[record["path"]] != record["sha256"]:
                        record["engines"][-1] = {**clam[record["path"]], "status": "failed", "findings": [],
                                                 "error": "file changed during the antivirus pass"}
                after = sha256_file(entry.path, limits.max_file_bytes, cancel)[0]
                states = {r["status"] for r in record["engines"]}
                if after != record["sha256"]:
                    record.update(status="changed_during_scan", note="content changed; engine results discarded",
                                  engines=[])
                elif "cancelled" in states:
                    record["status"] = "cancelled"
                elif not engines:
                    record.update(status="not_analysed", note="no analysis engine is installed")
                elif states <= {"completed", "unsupported"} and "completed" in states:
                    record["status"] = "analysed"
                else:
                    record.update(status="incomplete", note="one or more engines did not complete")
            except _Cancelled:
                record["status"] = "cancelled"
            except OSError as exc:
                # includes antivirus blocking the read: never treat as clean
                record.update(status="unreadable", note=f"file could not be read ({type(exc).__name__})", engines=[])
        record["assessment"] = assess(record)
        report["files"].append(record)

    folder.analyse([(os.path.join(os.path.dirname(e.path), os.path.basename(e.path)), r)
                    for e, r in zip(entries, report["files"]) if r["status"] == "analysed"], cancel)
    for r in report["files"]:
        r["assessment"] = assess(r)
    report["state"] = "cancelled" if cancel.is_set() else "finished"
    report["finished_utc"] = _now()
    counts = {}
    for f in report["files"]:
        counts[f["status"]] = counts.get(f["status"], 0) + 1
    report["summary"] = {"listed": len(entries), "recorded": len(report["files"]), "by_status": counts}
    tell(stage=report["state"], files_done=len(report["files"]), files_total=len(entries))
    return report


def export_json(report: dict, destination: str, scanned_paths) -> str:
    """Create a new file only, and never inside what was scanned."""
    dest = os.path.realpath(destination)
    for root in scanned_paths:
        real = os.path.realpath(root)
        if os.path.normcase(dest) == os.path.normcase(real) or (
                os.path.isdir(real) and os.path.normcase(dest).startswith(os.path.normcase(os.path.join(real, "")))):
            raise ValueError("the report must be saved outside the scanned files and folders")
    with open(dest, "x", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
    return dest
