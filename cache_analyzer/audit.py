"""
Append-only, hash-chained audit trail.

Every scan records who scanned what, when, and under which scope. Each
record hashes the previous record, so any tampering breaks the chain and
is detected by :func:`verify`.
"""
from __future__ import annotations

import getpass
import hashlib
import json
import os
import socket
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from cache_analyzer import __version__
from cache_analyzer.utils.dates import now_utc

DEFAULT_AUDIT_PATH = os.getenv("CCA_AUDIT_LOG", os.path.join("output", "audit.jsonl"))
GENESIS = "0" * 64


def _canonical(payload: Dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def record_hash(payload: Dict[str, Any], previous: str) -> str:
    return hashlib.sha256(f"{previous}|{_canonical(payload)}".encode()).hexdigest()


@dataclass
class AuditRecord:
    index: int
    timestamp: str
    actor: str
    host: str
    action: str
    targets: List[str]
    scope: Dict[str, Any]
    tool_version: str
    details: Dict[str, Any]
    previous: str
    hash: str

    def as_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "actor": self.actor,
            "host": self.host,
            "action": self.action,
            "targets": self.targets,
            "scope": self.scope,
            "tool_version": self.tool_version,
            "details": self.details,
            "previous": self.previous,
            "hash": self.hash,
        }


class AuditLog:
    def __init__(self, path: str = DEFAULT_AUDIT_PATH, actor: Optional[str] = None):
        self.path = path
        self.actor = actor or os.getenv("CCA_ACTOR") or _safe_user()
        directory = os.path.dirname(os.path.abspath(path))
        if directory:
            os.makedirs(directory, exist_ok=True)

    def _read(self) -> List[Dict[str, Any]]:
        if not os.path.isfile(self.path):
            return []
        records = []
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    records.append(json.loads(line))
        return records

    def append(
        self,
        action: str,
        targets: List[str],
        scope: Optional[Dict[str, Any]] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> AuditRecord:
        existing = self._read()
        previous = existing[-1]["hash"] if existing else GENESIS
        payload = {
            "index": len(existing),
            "timestamp": now_utc().isoformat(),
            "actor": self.actor,
            "host": socket.gethostname(),
            "action": action,
            "targets": sorted(set(targets)),
            "scope": scope or {},
            "tool_version": __version__,
            "details": details or {},
        }
        digest = record_hash(payload, previous)
        record = AuditRecord(previous=previous, hash=digest, **payload)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record.as_dict(), sort_keys=True) + "\n")
        return record

    def entries(self) -> List[Dict[str, Any]]:
        return self._read()

    def verify(self) -> Dict[str, Any]:
        """Verify the hash chain. Returns ``{"ok": bool, "records": int, "broken_at": index|None}``."""
        records = self._read()
        previous = GENESIS
        for index, entry in enumerate(records):
            payload = {k: v for k, v in entry.items() if k not in {"previous", "hash"}}
            expected = record_hash(payload, previous)
            if entry.get("previous") != previous or entry.get("hash") != expected:
                return {"ok": False, "records": len(records), "broken_at": index}
            previous = entry["hash"]
        return {"ok": True, "records": len(records), "broken_at": None}

    def export(self) -> str:
        return json.dumps(self.entries(), indent=2, sort_keys=True)


def _safe_user() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - container without a passwd entry
        return "unknown"
