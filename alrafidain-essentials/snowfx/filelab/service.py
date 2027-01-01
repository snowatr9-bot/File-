"""Upload batches and background scans. Scans COPIES; the person's originals are never touched."""
import os
import re
import secrets
import shutil
import tempfile
import threading

from .scanner import scan
from .storage import save_scan
from .walker import display, io_path

MAX_BATCH_BYTES = 2 * 1024**3
MAX_BATCH_FILES = 5000


def safe_relative(name: str) -> str:
    parts = []
    for part in name.replace("\\", "/").split("/"):
        part = re.sub(r'[<>:"|?*\x00-\x1f]', "_", part).rstrip(" .")
        if not part:
            continue
        if re.fullmatch(r"(?i)(con|prn|aux|nul|com\d|lpt\d)(\..*)?", part):
            part = "_" + part
        parts.append(part[:200])
    if not parts or len(parts) > 32:
        raise ValueError("invalid file name")
    return os.path.join(*parts)


class Service:
    def __init__(self, conn):
        self.conn, self.batches = conn, {}
        self.running = threading.Lock()          # one scan at a time

    def get(self, batch_id, user_id):
        batch = self.batches.get(batch_id)
        if not batch or batch["user"] != user_id:
            raise KeyError("not found")
        return batch

    def create(self, user_id) -> str:
        for old, b in list(self.batches.items()):       # one open batch per person
            if b["user"] == user_id and b["state"] != "scanning":
                self.discard(old, user_id)
        bid = secrets.token_hex(16)
        self.batches[bid] = {"user": user_id, "dir": tempfile.mkdtemp(prefix="filelab-"), "bytes": 0, "files": 0,
                             "state": "uploading", "progress": {}, "report": None, "cancel": threading.Event()}
        return bid

    def target(self, batch_id, user_id, name) -> tuple:
        b = self.get(batch_id, user_id)
        if b["state"] != "uploading" or b["files"] >= MAX_BATCH_FILES:
            raise ValueError("this batch accepts no more files")
        path = io_path(os.path.join(b["dir"], safe_relative(name)))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        b["files"] += 1
        return path, b

    def start(self, batch_id, user_id, **options) -> threading.Thread:
        b = self.get(batch_id, user_id)
        if b["state"] != "uploading":
            raise ValueError("already started")
        b["state"] = "queued"

        def work():
            with self.running:
                try:
                    b["state"] = "scanning"
                    report = scan([b["dir"]], cancel=b["cancel"], progress=b["progress"].update, **options)
                    root = display(io_path(b["dir"]))
                    for f in report["files"]:
                        f["path"] = os.path.relpath(f["path"], root)
                    report["roots"] = ["uploaded files"]
                    save_scan(self.conn, report, user_id)
                    b.update(report=report, state="done")
                except Exception as exc:              # noqa: BLE001 - shown to the person
                    b.update(state="error", progress={"error": type(exc).__name__})
                finally:
                    shutil.rmtree(b["dir"], ignore_errors=True)

        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        return thread

    def discard(self, batch_id, user_id):
        b = self.get(batch_id, user_id)
        b["cancel"].set()
        if b["state"] in ("uploading", "done", "error"):
            shutil.rmtree(b["dir"], ignore_errors=True)
            del self.batches[batch_id]
