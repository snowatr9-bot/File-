"""Engine 41. One clamscan run for the whole scan (the database loads once), inside the sandbox launcher."""
import os
import subprocess
import tempfile
import threading
import time

from .sandbox import ROOT, _Posix

LABEL = "Detected by ClamAV — Single Source"
MAX_OUTPUT = 16 * 1024 * 1024


def _launch(argv, temp):
    env = {"TEMP": temp, "TMP": temp, "TMPDIR": temp}
    env.update({n: os.environ[n] for n in ("SystemRoot", "SystemDrive", "WINDIR") if n in os.environ})
    if os.name != "nt":
        return _Posix(argv, env, ROOT)
    from .win32 import Worker
    # the low-integrity scanner can unpack only into a folder labelled low
    subprocess.run(["icacls", temp, "/setintegritylevel", "(OI)(CI)L"], check=True, capture_output=True)
    return Worker(argv, env, os.path.dirname(argv[0]), 4096, 6 * 3600)


def _run(argv, temp, cancel, timeout):
    proc = _launch(argv, temp)
    out, size = [], [0]

    def read():
        try:
            while chunk := proc.stdout.read1(65536):
                size[0] += len(chunk)
                if size[0] > MAX_OUTPUT:
                    return
                out.append(chunk)
        except (OSError, ValueError):
            pass

    reader = threading.Thread(target=read, daemon=True)
    try:
        proc.stdin.close()
        reader.start()
        end = time.monotonic() + timeout
        while proc.poll() is None:
            if cancel.is_set() or time.monotonic() > end or size[0] > MAX_OUTPUT:
                return None, b""
            time.sleep(0.05)
        reader.join(5)
        return proc.poll(), b"".join(out)
    finally:
        proc.kill()
        if reader.ident:
            reader.join(5)
        proc.close()


def classify(name: str) -> tuple:
    if name.startswith("Heuristics.Limits") or name.startswith("Heuristics.Encrypted"):
        return "inconclusive", "low"
    if name.startswith(("Heuristics.", "PUA.")):
        return "heuristic", "medium"
    return "signature", "high"


def scan_batch(paths, exe, database, cancel, timeout=6 * 3600) -> dict:
    """path -> engine result. A path without an explicit OK or FOUND line is never treated as clean."""
    def result(status, findings=(), error=None):
        return {"engine": "clamav", "number": 41, "name": "ClamAV signatures", "version": version,
                "status": status, "findings": list(findings), "error": error, "seconds": 0.0}

    version = "unknown"
    wanted = {p: None for p in paths if "\n" not in p and "\r" not in p}
    error = "no result from ClamAV for this file"
    try:
        with tempfile.TemporaryDirectory(prefix="filelab-clam-") as temp:
            code, raw = _run([exe, f"--database={database}", "--version"], temp, cancel, 120)
            if code != 0:
                raise OSError("ClamAV did not report a version")
            version = raw.decode("utf-8", "replace").strip()[:200]
            listing = os.path.join(temp, "files.txt")
            with open(listing, "w", encoding="utf-8", errors="surrogateescape") as fh:
                fh.writelines(p + "\n" for p in wanted)
            code, raw = _run([exe, f"--database={database}", f"--file-list={listing}", f"--tempdir={temp}",
                              "--no-summary", "--alert-exceeds-max=yes", "--alert-encrypted=yes",
                              "--max-filesize=512M", "--max-scansize=1024M"], temp, cancel, timeout)
        if code not in (0, 1, 2):
            raise OSError("ClamAV was stopped or crashed")
        for line in raw.decode("utf-8", "surrogateescape").splitlines():
            path, sep, verdict = line.rpartition(": ")
            if not sep or path not in wanted:
                continue
            if verdict == "OK" and wanted[path] is None:
                wanted[path] = result("completed")
            elif verdict.endswith(" FOUND"):
                sig = verdict[:-6]
                what, severity = classify(sig)
                if what == "inconclusive":
                    wanted[path] = result("inconclusive", error=sig)
                else:
                    wanted[path] = result("completed", [{
                        "code": what, "severity": severity,
                        "title": LABEL if what == "signature" else "ClamAV heuristic or unwanted-program alert",
                        "detail": "", "evidence": {"signature": sig, "database": version}}])
    except (OSError, subprocess.SubprocessError) as exc:
        error = f"ClamAV unavailable: {exc}"[:300]
    return {p: wanted.get(p) or result("failed", error=error) for p in paths}
