# File & Folder Forensics Lab: current architecture (unfinished)

## Flow
`web/filelab.html` uploads copies → `web_api.py` → `service.py` (temporary batch, background scan)
→ `scanner.py` → `walker.py` (links not followed) → `applicability.py` (which engines) → `sandbox.py`
→ `worker.py` → `engines/` → validated JSON (`protocol.py`) → `folder.py` (engines 48-50)
→ assessment → `storage.py` (history) → JSON report.

ClamAV (`clamav.py`) runs once for the whole scan. YARA and the hash list get their own workers.
Other parsers for one file share one worker; unanswered ones are rerun separately.
Windows limits are in `win32.py`; Linux (development) uses rlimits.

## Command line
`python -m snowfx.filelab PATH... --json report.json [--clamscan EXE --clamdb DIR] [--yara DIR] [--hashes FILE]`

## Tests
`python -m unittest discover -s tests/filelab` (standard library only; ClamAV is faked).

## Assessments
confirmed_malicious, suspicious, no_threat_detected (only if ClamAV and YARA both completed),
inconclusive, insufficient_evidence.

Security limits, risks and remaining work: `HANDOFF.md`.
