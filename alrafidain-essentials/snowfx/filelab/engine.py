"""File engine contract and registry (separate from snowfx.core.engine.REGISTRY on purpose)."""
import importlib

SEVERITIES = ("info", "low", "medium", "high")
CHILD_STATUSES = ("completed", "unsupported", "inconclusive", "failed", "limit_exceeded")


class Unsupported(Exception):
    pass


class Inconclusive(Exception):
    pass


class FileEngine:
    id = ""            # unique, stable
    number = 0         # position in the 50-engine plan
    name = ""
    version = "0.0.0"

    def analyze(self, path: str) -> list:
        """Runs ONLY inside the worker process. Read-only. Return a list of finding() dicts."""
        raise NotImplementedError


def finding(code: str, severity: str, title: str, detail: str = "", **evidence) -> dict:
    return {"code": code, "severity": severity, "title": title, "detail": detail, "evidence": evidence}


FILE_REGISTRY: dict = {}
ENGINE_MODULES: list = ["snowfx.filelab.engines.core", "snowfx.filelab.engines.yara", "snowfx.filelab.engines.more", "snowfx.filelab.engines.binary", "snowfx.filelab.engines.deep", "snowfx.filelab.engines.vba"]


def register(cls):
    if not cls.id or cls.id in FILE_REGISTRY:
        raise ValueError(f"missing or duplicate engine id: {cls.id!r}")
    FILE_REGISTRY[cls.id] = cls()
    return cls


def load_all() -> dict:
    for module in ENGINE_MODULES:
        importlib.import_module(module)
    return FILE_REGISTRY
