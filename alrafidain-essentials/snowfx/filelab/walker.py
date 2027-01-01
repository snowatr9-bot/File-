"""List files for a scan. Read-only; links, junctions and other reparse points are reported, never followed."""
import os
import stat
from dataclasses import dataclass

REPARSE = 0x400


@dataclass(frozen=True)
class Entry:
    path: str                 # real path used for access
    size: int = 0
    skipped: str | None = None


def display(path: str) -> str:
    if path.startswith("\\\\?\\UNC\\"):
        path = "\\\\" + path[8:]
    elif path.startswith("\\\\?\\"):
        path = path[4:]
    return path.encode("utf-8", "backslashreplace").decode("utf-8")


def io_path(path: str) -> str:
    """Absolute path; on Windows with the extended-length prefix so deep folders work."""
    full = os.path.abspath(path)
    if os.name == "nt" and not full.startswith("\\\\?\\"):
        return "\\\\?\\UNC\\" + full[2:] if full.startswith("\\\\") else "\\\\?\\" + full
    return full


def _classify(path, st):
    if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & REPARSE:
        return "link, junction or cloud placeholder (not followed)"
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        return "not a regular file"
    return None


def walk(roots, limits, cancel=None):
    seen, count = set(), 0
    stack = [(io_path(r), 0) for r in reversed(list(roots))]
    while stack:
        if cancel is not None and cancel.is_set():
            return
        path, depth = stack.pop()
        key = os.path.normcase(path)
        if key in seen:
            continue
        seen.add(key)
        try:
            st = os.lstat(path)
        except OSError as exc:
            yield Entry(path, skipped=f"cannot access ({type(exc).__name__})")
            continue
        reason = _classify(path, st)
        if reason:
            yield Entry(path, skipped=reason)
        elif stat.S_ISDIR(st.st_mode):
            if depth >= limits.max_depth:
                yield Entry(path, skipped="folder depth limit")
                continue
            try:
                with os.scandir(path) as it:
                    names = sorted(e.path for e in it)
            except OSError as exc:
                yield Entry(path, skipped=f"cannot list folder ({type(exc).__name__})")
                continue
            stack.extend((p, depth + 1) for p in reversed(names))
        else:
            if count >= limits.max_files:
                yield Entry(path, skipped="file count limit reached; the scan is incomplete")
                return
            count += 1
            if st.st_size > limits.max_file_bytes:
                yield Entry(path, st.st_size, "larger than the file size limit")
            else:
                yield Entry(path, st.st_size)
