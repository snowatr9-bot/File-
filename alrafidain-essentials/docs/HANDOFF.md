# Development handoff: Al-Rafidain Essentials (NOT a release)

Prepared 1 January 2027. Purpose: finish v1.0 in a Windows-capable environment.
Current status: 43 of 48 File Lab engines written; no installer or portable ZIP built from this code.
Also read `FILELAB.md` (architecture), `FILELAB_ENGINES.md` (engine list).

## Rules
- Keep Image Lab behaviour unchanged. The File Lab keeps its own registry.
- One exact ClamAV signature is "Detected by ClamAV — Single Source", never Confirmed malicious by itself.
- Confirmed malicious currently needs that plus a high-severity YARA match (proposed, not approved by the owner).
- Failed, missing or inapplicable engines never count as clean. No percentage scores. No placeholders.
- Disk images and deleted-file recovery (engines 45, 46) are out of v1.0.
- Do not ask the owner to run tests or collect logs. Call something verified only after running it.

## 1. Missing engines
Each needs positive, clean and malformed-input cases.
| # | Engine | Implementation | Evidence |
|---|---|---|---|
| 11 | Alternate data streams | ctypes FindFirstStreamW/FindNextStreamW | stream names and sizes |
| 12 | Hidden/system attributes | GetFileAttributesW | attribute names |
| 15 | RAR and 7Z | bundled 7-Zip `l -slt`, launched like `clamav.py` (never extract to user folders) | entries, encryption, unsafe paths |
| 29 | Authenticode | WinVerifyTrust, cache-only retrieval | trust status, signer, timestamp; revocation "unknown offline" |
| 31 | Capabilities | bundled capa and rules | rule name, ATT&CK id, address |

11 and 12 cannot work on uploaded copies. Add a Tauri folder picker that passes picked paths to the server,
accept only those paths, and scan in place read-only.

## 2. Incomplete integrations
**ClamAV** (`snowfx/filelab/clamav.py`, tested only with a fake script)
- Pin a release and hash; ship `clamscan.exe` and DLLs as a separate program.
- Wire `SNOWFX_CLAMSCAN` and `SNOWFX_CLAMDB` in `desktop/launcher.py`; add manual database import with
  signature verification and show the database date.
- Verify command flags, output parsing, non-ASCII and `\\?\` paths, memory limit (4 GB now), low-integrity
  temp folder (`icacls`), and EICAR.

**YARA-X** (`engines/yara.py`, never run)
- Add a pinned `yara-x` to requirements and the bundle; check the API calls; test with rules.
- Wire `SNOWFX_YARA_RULES`. Show rule authors. Compile rules once per worker if large sets are slow.

**Hash list** (engine 43): needs an import screen and `SNOWFX_HASHLIST`.

**7-Zip, capa:** not started.

## 3. Incomplete engines to deepen
3 checks PNG only. 30 covers ELF, not Mach-O. 39 reads EML, not MSG. 40 checks the table directory only.
50 is a simple chunk comparison (files up to 5 MB, first 2000). 19 does not open compressed PDF objects.
25 matches control words only. Review every detector against realistic clean files for false positives.

## 4. Security requirements
Required before public release:
- Workers and external tools run in an AppContainer with no network capability and read access only to the
  runtime and the one file analysed. Fail closed. Verify from inside a worker.
- Keep: JSON-only replies with validation, no pickle, time/CPU/memory/size/output limits, no execution of
  scanned content, no following links.

Known risks today:
- Workers can read any file the user can read, and the OS does not block their network access.
  The Python audit hook does not stop native code.
- Parsers for one file share a process: a compromised parser can forge other parser results for that file.
- `win32.py` (restricted low-integrity token, job object) has never run.
- Defender may block or quarantine samples; such files are "unreadable", never clean.
- Upload copies sit in the temp folder during a scan; a crash can leave them behind. Add start-up cleanup.
- Scan history holds file paths and found URLs; it has no deletion or retention control.
- The Image Lab still returns isolated-engine results with `pickle` (`snowfx/core/isolation.py`).

## 5. Dependencies, licences, external tools
Existing product: `requirements*.txt`, `THIRD_PARTY_NOTICES.md`, `desktop/LICENSING_REPORT.md`.
The File Lab's Python code uses the standard library, plus Starlette for its routes.
Rust crate licences are not audited. The project's own code has no licence applied (owner decision).
The public build excludes the CASIA-derived fusion models; keep them out. RAIW weights are never packaged.

To add (licences from general knowledge unless noted; read the shipped files before release). Their licence
texts and source archives are NOT in this package.
| Tool | Licence | Obligation |
|---|---|---|
| ClamAV | GPL-2.0-only | licence text and corresponding source |
| ClamAV databases | separate terms | read before redistributing |
| yara-x | BSD-3-Clause | notice |
| YARA rules (e.g. signature-base) | DRL 1.1 and others, per rule | keep authors; filter by licence |
| 7-Zip | LGPL-2.1+, BSD parts, unRAR restriction | notices and texts |
| capa and rules | Apache-2.0 | licence and notices |

Build tools: Windows x64, Rust stable, Node 22, uv, Tauri CLI 2, NSIS (fetched by Tauri), WebView2.

## 6. Arabic localization status
- Image Lab: existing Arabic (`web/js/i18n.js`, `locale_ar*.js`, Arabic PDF). Not changed, not re-reviewed.
- File Lab screen: labels, verdicts, statuses, severities, finding titles (`filelab_ar.js`), evidence field
  names and common notes are translated. The screen has never been displayed in a browser.
- Still English: engine names, most engine error texts, some evidence values and field names, limitations,
  JSON keys and values, command-line output. The home-page link is one bilingual line.
- PDF reports for the File Lab do not exist. Build them on `snowfx/reports` with its Arabic shaping.

## 7. Preserving and verifying the Image Lab
Shared changes to review: `snowfx/api/app.py` (File Lab routes and an upload size limit), `web/js/main.js`
(one link), `migrations/003_filelab.sql` (new tables, applied at start-up), `snowfx/filelab/` (new).
`MANIFEST_SHA256.txt` was regenerated.

Comparison run here, original upload versus current code, without pytest or the image dependencies:
both gave 26 passed, 3 failed, 45 modules not importable. The same three failed (missing pydantic,
a missing benchmark dependency, and a refused connection). This covers only a small part of the suite.

To verify: install `requirements.txt`, `requirements-ai.txt`, `requirements-dev.txt`; run `pytest` on the
original upload and on this code and compare; then in the installed app run each image engine, a report
export, and an upgrade over a COPY of an existing user database.

## 8. Windows build and release
Warning: `tauri.conf.json` and `desktop/RELEASE_NOTES.md` already say 1.0.0, and the workflow's `publish`
input creates a public v1.0.0 release. Leave it off and use a pre-release version until acceptance.

1. `python -m unittest discover -s tests/filelab`, then full `pytest`.
2. CI route: copy `desktop/build-installers.yml` to `.github/workflows/`. It unpacks the last `*hybrid*.zip`
   in the repository root, so zip the `alrafidain-essentials` folder as `alrafidain-hybrid-<name>.zip`.
   It also builds Linux and downloads RAIW weights for testing; remove the Linux entry for Windows only.
3. Local route (from `desktop/`, Git Bash): `uv python install 3.13 --install-dir pyrt`;
   `python stage.py <that python folder>`; `uv pip install --python src-tauri/payload/python/python.exe
   --break-system-packages -r ../requirements.txt -r ../requirements-ai.txt`;
   `npx @tauri-apps/cli@2 build --bundles nsis`.
4. Extend `stage.py` to copy external tools, rules, licence texts and notices (it does not today).
5. Create the portable ZIP (no script exists): package the built exe with its `payload` folder and check
   that it starts on a clean machine without Python. Handle the WebView2 requirement.
6. Write Arabic and English user guides (including the File Lab), technical documentation, release notes,
   security disclosures. Sign the installer if a certificate is available. Publish SHA-256 sums.

## 9. Not verified
- Anything on Windows: launcher, sandbox, shared workers, junction handling, long paths, installer,
  upgrade, uninstall.
- Real ClamAV and YARA-X; 7-Zip and capa are absent.
- File Lab web routes and screen in a running application.
- Most of the existing test suite and all Image Lab functions in a running app.
- Detection accuracy, false-positive rate, resistance to hostile files, large-folder performance.
- Licence compliance (not legal review).
- File Lab tests here ran on Linux with Python 3.12 (the build uses 3.13); two Windows-only tests were skipped.

## Acceptance for v1.0
48 engines; integrations working offline; Arabic and English screens and reports; Image Lab unchanged;
security requirements met or disclosed; installer and portable ZIP tested; documents and licences included.
