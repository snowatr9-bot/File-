"""JSON only between the server and a worker. Nothing received from a worker is ever unpickled or evaluated.

The reply is untrusted: size-capped by the reader, then every key, type and length is checked here.
"""
import json
import math

from .engine import CHILD_STATUSES, SEVERITIES

VERSION = 1
MAX_FINDINGS = 1000
MAX_EVIDENCE_KEYS = 64
MAX_TEXT = 4000


class ProtocolError(Exception):
    pass


def _text(value, limit=MAX_TEXT):
    if not isinstance(value, str) or len(value) > limit:
        raise ProtocolError("invalid text field")
    # lone surrogates would break SQLite and report writers
    return value.encode("utf-8", "backslashreplace").decode("utf-8")


def _exact(obj, keys):
    if not isinstance(obj, dict) or set(obj) != set(keys):
        raise ProtocolError("unexpected or missing keys")


def _no_constant(_):
    raise ProtocolError("non-finite number")


def _scalar(value):
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int) and -2**63 <= value < 2**63:
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    return _text(value)


def parse_reply(raw: bytes, request_id: str, engine_id: str, engine_version: str) -> dict:
    try:
        data = json.loads(raw.decode("utf-8"), parse_constant=_no_constant)
    except ProtocolError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ProtocolError("reply is not valid JSON") from exc
    _exact(data, ("protocol", "request_id", "engine", "version", "status", "findings", "error"))
    if (data["protocol"], data["request_id"], data["engine"], data["version"]) != (
            VERSION, request_id, engine_id, engine_version):
        raise ProtocolError("reply does not match the request")
    if data["status"] not in CHILD_STATUSES:
        raise ProtocolError("unknown status")
    findings = data["findings"]
    if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
        raise ProtocolError("invalid findings list")
    if findings and data["status"] != "completed":
        raise ProtocolError("findings from an engine that did not complete")
    clean = []
    for item in findings:
        _exact(item, ("code", "severity", "title", "detail", "evidence"))
        if item["severity"] not in SEVERITIES:
            raise ProtocolError("unknown severity")
        evidence = item["evidence"]
        if not isinstance(evidence, dict) or len(evidence) > MAX_EVIDENCE_KEYS:
            raise ProtocolError("invalid evidence")
        clean.append({"code": _text(item["code"], 100), "severity": item["severity"],
                      "title": _text(item["title"], 300), "detail": _text(item["detail"]),
                      "evidence": {_text(k, 100): _scalar(v) for k, v in evidence.items()}})
    error = None if data["error"] is None else _text(data["error"])
    return {"status": data["status"], "findings": clean, "error": error}
