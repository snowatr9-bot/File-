"""Scan history. `conn` is a context-manager factory such as snowfx.evidence.store.Store.conn."""
import json


def save_scan(conn, report: dict, user_id: int) -> None:
    head = {k: v for k, v in report.items() if k != "files"}
    with conn() as c:
        c.execute("INSERT INTO filelab_scans(id,user_id,state,started_utc,finished_utc,head_json) VALUES (?,?,?,?,?,?)",
                  (report["scan_id"], user_id, report["state"], report["started_utc"], report["finished_utc"],
                   json.dumps(head)))
        c.executemany("INSERT INTO filelab_files(scan_id,seq,path,size,sha256,status,record_json) VALUES (?,?,?,?,?,?,?)",
                      [(report["scan_id"], i, f["path"], f["size"], f["sha256"], f["status"], json.dumps(f))
                       for i, f in enumerate(report["files"])])


def load_scan(conn, scan_id: str, user_id: int) -> dict:
    with conn() as c:
        head = c.execute("SELECT head_json FROM filelab_scans WHERE id=? AND user_id=?", (scan_id, user_id)).fetchone()
        if not head:
            raise KeyError("scan not found")
        rows = c.execute("SELECT record_json FROM filelab_files WHERE scan_id=? ORDER BY seq", (scan_id,)).fetchall()
    return {**json.loads(head[0]), "files": [json.loads(r[0]) for r in rows]}
