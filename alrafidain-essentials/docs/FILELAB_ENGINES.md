# File Lab engines written: 43 of 48

Written is not the same as verified. Engine 42 (YARA) has never run rules.
Missing: 11, 12, 15, 29, 31. Out of v1.0: 45, 46.

| # | Engine | Source |
|---|---|---|
| 1 | Signature identification | `engines/core.py` |
| 2 | Extension mismatch | `engines/core.py` |
| 3 | Header and footer integrity | `engines/more.py` |
| 4 | Polyglot structure | `engines/binary.py` |
| 5 | Appended data | `engines/core.py` |
| 6 | Entropy | `engines/core.py` |
| 7 | URLs and addresses | `engines/core.py` |
| 8 | Deceptive filename | `engines/core.py` |
| 9 | Embedded program carving | `engines/binary.py` |
| 10 | Encoded payloads | `engines/more.py` |
| 13 | Document metadata | `engines/deep.py` |
| 14 | ZIP structure | `engines/core.py` |
| 16 | Nested archive inspection | `engines/deep.py` |
| 17 | Unsafe archive entries | `engines/core.py` |
| 18 | PDF cross-reference structure | `engines/binary.py` |
| 19 | PDF active content | `engines/core.py` |
| 20 | PDF revision history | `engines/more.py` |
| 21 | Office package structure | `engines/more.py` |
| 22 | Legacy compound document structure | `engines/deep.py` |
| 23 | VBA macro source | `engines/vba.py` |
| 24 | Office data-exchange links | `engines/deep.py` |
| 25 | RTF embedded objects | `engines/binary.py` |
| 26 | PE structure | `engines/binary.py` |
| 27 | PE imported functions | `engines/deep.py` |
| 28 | PE sections and packing | `engines/binary.py` |
| 30 | ELF program headers | `engines/binary.py` |
| 32 | Script analysis | `engines/more.py` |
| 33 | Embedded keys and credentials | `engines/binary.py` |
| 34 | Windows shortcut | `engines/more.py` |
| 35 | CSV formula injection | `engines/more.py` |
| 36 | JSON, XML and YAML safety | `engines/more.py` |
| 37 | Configuration and autorun files | `engines/more.py` |
| 38 | SQLite database | `engines/more.py` |
| 39 | Email message | `engines/more.py` |
| 40 | Font table directory | `engines/binary.py` |
| 41 | ClamAV signatures (never run against ClamAV) | `clamav.py` |
| 42 | YARA rules | `engines/yara.py` |
| 43 | Known-bad hash list | `engines/more.py` |
| 44 | Cryptographic hashes | `engines/more.py` |
| 47 | Embedded timestamps | `engines/binary.py` |
| 48 | Folder structure | `folder.py` |
| 49 | Exact duplicates | `folder.py` |
| 50 | Similar files | `folder.py` |
