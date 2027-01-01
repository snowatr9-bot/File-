"""python -m snowfx.filelab PATH [PATH ...] --json report.json   (Ctrl+C cancels)"""
import argparse
import signal
import sys
import threading

from .scanner import export_json, scan


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="snowfx.filelab")
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--json", required=True, help="new report file, outside the scanned folders")
    ap.add_argument("--clamscan")
    ap.add_argument("--clamdb")
    ap.add_argument("--yara", help="folder of .yar rules")
    ap.add_argument("--hashes", help="file with one known-bad SHA-256 per line")
    args = ap.parse_args(argv)
    if bool(args.clamscan) != bool(args.clamdb):
        ap.error("--clamscan and --clamdb go together")
    cancel = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: cancel.set())

    def progress(p):
        if p["stage"] == "scanning" and p["engine"] is None:
            print(f"{p['files_done'] + 1}/{p['files_total']}", file=sys.stderr)

    report = scan(args.paths, progress=progress, cancel=cancel, yara_rules=args.yara, hash_list=args.hashes,
                  clamav=(args.clamscan, args.clamdb) if args.clamscan else None)
    export_json(report, args.json, args.paths)
    print(report["state"], report["summary"]["by_status"])
    return 0 if report["state"] == "finished" else 2


if __name__ == "__main__":
    sys.exit(main())
