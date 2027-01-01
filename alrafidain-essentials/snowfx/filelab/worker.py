"""Worker process: one engine, one file, JSON request on stdin, JSON reply on stdout.

The audit hook is defence in depth against mistakes in our own parsers. It is NOT a sandbox: native
code that has been taken over can bypass it. The operating-system limits are in sandbox.py / win32.py.
"""
import importlib
import json
import os
import sys

_BLOCKED = ("socket.", "subprocess.", "os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.fork",
            "os.startfile", "_winapi.CreateProcess", "os.remove", "os.rename", "os.rmdir", "os.mkdir",
            "os.chmod", "os.truncate", "shutil.")
_WRITE = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND


def _guard(event, args):
    if event.startswith(_BLOCKED):
        raise PermissionError(f"blocked in analysis worker: {event}")
    if event == "open" and len(args) > 2 and isinstance(args[2], int) and args[2] & _WRITE:
        raise PermissionError("blocked in analysis worker: opening a file for writing")


def _posix_limits(memory_mb, cpu_s):
    if os.name != "posix":
        return                              # Windows limits are applied by the parent's Job Object
    import resource
    for kind, value in ((resource.RLIMIT_AS, memory_mb * 2**20), (resource.RLIMIT_CPU, cpu_s),
                        (resource.RLIMIT_FSIZE, 0), (resource.RLIMIT_CORE, 0)):
        hard = resource.getrlimit(kind)[1]
        value = value if hard == resource.RLIM_INFINITY else min(value, hard)
        resource.setrlimit(kind, (value, value))


def handle(req):
    reply = {"protocol": 1, "request_id": req["request_id"], "engine": req["engine"],
             "version": req["version"], "status": "failed", "findings": [], "error": None}
    try:
        from .engine import Inconclusive, Unsupported
        instance = getattr(importlib.import_module(req["module"]), req["cls"])()
        instance.config = req.get("config") or {}
        try:
            reply.update(status="completed", findings=instance.analyze(req["path"]))
        except Unsupported as exc:
            reply.update(status="unsupported", error=str(exc)[:500])
        except Inconclusive as exc:
            reply.update(status="inconclusive", error=str(exc)[:500])
        return json.dumps(reply, allow_nan=False).encode()
    except MemoryError:
        reply.update(status="limit_exceeded", findings=[], error="memory limit reached")
    except BaseException as exc:            # noqa: BLE001 - reported, never silent
        reply.update(status="failed", findings=[], error=type(exc).__name__)
    return json.dumps(reply).encode()


def main():
    """One request per line, one reply per line. A worker serves a single file, then exits."""
    out = os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)                           # stray prints from libraries must not corrupt the reply
    sys.stdout = sys.stderr
    guarded = False
    for line in sys.stdin.buffer:
        req = json.loads(line)
        if not guarded:
            _posix_limits(req["memory_mb"], req["cpu_s"])
            sys.addaudithook(_guard)
            guarded = True
        out.write(handle(req) + b"\n")
        out.flush()


if __name__ == "__main__":
    main()
