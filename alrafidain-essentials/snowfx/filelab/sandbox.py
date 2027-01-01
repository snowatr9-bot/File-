"""Run one engine on one file in a fresh, limited worker process and validate its JSON reply."""
import json
import os
import secrets
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

from .protocol import VERSION, ProtocolError, parse_reply

ROOT = str(Path(__file__).resolve().parents[2])


class _Posix:
    """Development and CI on Linux. Windows is the supported target."""

    def __init__(self, argv, env, cwd):
        self.p = subprocess.Popen(argv, env=env, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, start_new_session=True)
        self.stdin, self.stdout = self.p.stdin, self.p.stdout

    def poll(self):
        return self.p.poll()

    def kill(self):
        try:
            os.killpg(self.p.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        self.p.wait()

    def close(self):
        for stream in (self.stdin, self.stdout):
            try:
                stream.close()
            except OSError:
                pass


def _spawn(limits):
    env = {"PYTHONPATH": os.pathsep.join([ROOT] + [p for p in sys.path if p]),
           "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}
    for name in ("SystemRoot", "SystemDrive", "WINDIR"):
        if name in os.environ:
            env[name] = os.environ[name]
    if os.name == "nt":
        from .win32 import Worker
        # a venv's python.exe starts a second process, which the one-process job limit would refuse
        python = getattr(sys, "_base_executable", None) or sys.executable
        return Worker([python, "-P", "-B", "-m", "snowfx.filelab.worker"], env, ROOT,
                      limits.engine_memory_mb, limits.engine_cpu_s)
    return _Posix([sys.executable, "-P", "-B", "-m", "snowfx.filelab.worker"], env, ROOT)


def run_engine(engine, path: str, limits, cancel: threading.Event | None = None) -> dict:
    cancel = cancel or threading.Event()
    result = {"engine": engine.id, "number": engine.number, "name": engine.name, "version": engine.version,
              "status": "failed", "findings": [], "error": None, "seconds": 0.0}
    started = time.monotonic()

    def done(status, error=None, findings=()):
        result.update(status=status, error=error, findings=list(findings),
                      seconds=round(time.monotonic() - started, 3))
        return result

    if cancel.is_set():
        return done("cancelled")
    request_id = secrets.token_hex(16)
    request = json.dumps({"protocol": VERSION, "request_id": request_id, "engine": engine.id,
                          "version": engine.version, "module": type(engine).__module__,
                          "cls": type(engine).__qualname__, "path": path, "config": getattr(engine, "config", {}),
                          "memory_mb": limits.engine_memory_mb, "cpu_s": limits.engine_cpu_s}).encode() + b"\n"
    try:
        proc = _spawn(limits)
    except OSError as exc:
        return done("sandbox_unavailable", f"worker not started, file not analysed: {exc}")

    chunks, too_big = [], threading.Event()

    def send():
        try:
            proc.stdin.write(request)
            proc.stdin.close()
        except (OSError, ValueError):
            pass

    def receive():
        size = 0
        try:
            while chunk := proc.stdout.read1(65536):
                size += len(chunk)
                if size > limits.max_result_bytes:
                    too_big.set()
                    return
                chunks.append(chunk)
        except (OSError, ValueError):
            pass

    threads = [threading.Thread(target=f, daemon=True) for f in (send, receive)]
    try:
        for t in threads:
            t.start()
        while proc.poll() is None:
            if cancel.is_set():
                return done("cancelled")
            if too_big.is_set():
                return done("limit_exceeded", "reply larger than the result limit")
            if time.monotonic() - started > limits.engine_timeout_s:
                return done("timeout", f"stopped after {limits.engine_timeout_s:g} s")
            time.sleep(0.02)
        threads[1].join(5)
        if too_big.is_set():
            return done("limit_exceeded", "reply larger than the result limit")
        if proc.poll() != 0 or threads[1].is_alive():
            return done("crashed", f"worker ended with exit code {proc.poll()}")
        try:
            reply = parse_reply(b"".join(chunks), request_id, engine.id, engine.version)
        except ProtocolError as exc:
            return done("protocol_error", str(exc))
        return done(reply["status"], reply["error"], reply["findings"])
    finally:
        proc.kill()
        for t in threads:
            if t.ident:
                t.join(5)
        proc.close()


SEPARATE = ("yara", "known_hash")          # detectors never share a process with parsers


def run_engines(engines, path: str, limits, cancel) -> list:
    """All parsers for ONE file share a worker. Anything not answered cleanly is rerun on its own."""
    shared = [e for e in engines if e.id not in SEPARATE]
    results, jobs = {}, []
    for e in shared:
        rid = secrets.token_hex(16)
        jobs.append((e, rid, json.dumps({"protocol": VERSION, "request_id": rid, "engine": e.id,
                    "version": e.version, "module": type(e).__module__, "cls": type(e).__qualname__,
                    "path": path, "config": getattr(e, "config", {}), "memory_mb": limits.engine_memory_mb,
                    "cpu_s": limits.engine_cpu_s}).encode() + b"\n"))
    proc = None
    if len(jobs) > 1 and not cancel.is_set():
        try:
            proc = _spawn(limits)
        except OSError:
            pass
    if proc:
        chunks = []

        def talk():
            try:
                proc.stdin.write(b"".join(j[2] for j in jobs))
                proc.stdin.close()
                size = 0
                while size <= limits.max_result_bytes and (chunk := proc.stdout.read1(65536)):
                    size += len(chunk)
                    chunks.append(chunk)
            except (OSError, ValueError):
                pass

        thread = threading.Thread(target=talk, daemon=True)
        started = time.monotonic()
        try:
            thread.start()
            while thread.is_alive() and not cancel.is_set() and time.monotonic() - started < limits.engine_timeout_s:
                thread.join(0.02)
        finally:
            proc.kill()
            thread.join(5)
            proc.close()
        for (e, rid, _), line in zip(jobs, b"".join(chunks).split(b"\n")[:-1]):
            try:
                reply = parse_reply(line, rid, e.id, e.version)
            except ProtocolError:
                break
            results[e.id] = {"engine": e.id, "number": e.number, "name": e.name, "version": e.version,
                             "seconds": 0.0, **reply}
    return [results.get(e.id) or run_engine(e, path, limits, cancel) for e in engines]
