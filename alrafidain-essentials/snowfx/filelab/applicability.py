"""Decide in the parent which engines to launch, from the name and first bytes only (no parsing)."""
from .engines.core import SIGS

ZIPLIKE = {"appended": ("png", "pdf", "zip"), "integrity": ("png",), "zip_structure": ("zip",),
           "unsafe_entries": ("zip",), "pdf_active": ("pdf",), "pdf_revisions": ("pdf",),
           "pdf_structure": ("pdf",), "sqlite": ("sqlite",), "pe_structure": ("pe",), "pe_sections": ("pe",),
           "elf": ("elf",), "metadata": ("pdf", "zip"), "nested": ("zip",), "ole2": ("ole2",), "pe_imports": ("pe",), "vba": ("ole2", "zip"), "timestamps": ("pe", "zip")}
EXTS = {"dde": "docx docm xlsx xlsm", "ooxml": "docx docm xlsx xlsm pptx pptm", "script": "ps1 bat cmd vbs js hta", "csv": "csv tsv",
        "structured": "json xml yaml yml", "config": "inf reg ini cfg conf", "email": "eml", "font": "ttf otf"}
MAGIC = {"lnk": b"L\x00\x00\x00", "rtf": b"{\\rt"}
NEEDS_CONFIG = ("yara", "known_hash")


def applies(engine, name: str, head: bytes) -> bool:
    key = engine.id
    if key in NEEDS_CONFIG:
        return bool(engine.config)
    if key in ZIPLIKE:
        return next((k for sig, k in SIGS if head.startswith(sig)), None) in ZIPLIKE[key]
    if key in EXTS:
        return name.rsplit(".", 1)[-1].lower() in EXTS[key].split()
    if key in MAGIC:
        return head.startswith(MAGIC[key])
    return True
