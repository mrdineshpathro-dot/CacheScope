"""
Portable scan bundles (``.cca``).

A bundle is a ZIP archive containing:

* ``manifest.json``  -- tool version, timestamps, target list, hashes
* ``report.json``    -- the full analysis report (already redacted if requested)
* ``responses/*.json`` -- the recorded responses (optional)

Bundles can be encrypted with a passphrase (PBKDF2-HMAC-SHA256 +
Fernet, from the optional ``cryptography`` dependency). Encryption is
opt-in and the passphrase is never stored.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import time
import zipfile
from typing import Any, Dict, List, Optional

from cache_analyzer import __version__
from cache_analyzer.models import Report
from cache_analyzer.utils.validators import ValidationError

BUNDLE_VERSION = 1
MANIFEST = "manifest.json"
REPORT = "report.json"
RESPONSES_DIR = "responses"


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=480_000)
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))


def _encrypt(data: bytes, passphrase: str) -> bytes:
    from cryptography.fernet import Fernet

    salt = os.urandom(16)
    token = Fernet(_derive_key(passphrase, salt)).encrypt(data)
    return b"CCAENC1" + salt + token


def _decrypt(blob: bytes, passphrase: str) -> bytes:
    from cryptography.fernet import Fernet, InvalidToken

    if not blob.startswith(b"CCAENC1"):
        raise ValidationError("Bundle is not encrypted.")
    salt, token = blob[7:23], blob[23:]
    try:
        return Fernet(_derive_key(passphrase, salt)).decrypt(token)
    except InvalidToken as exc:
        raise ValidationError("Incorrect passphrase or corrupted bundle.") from exc


def create_bundle(
    path: str,
    report: Report,
    *,
    responses: Optional[List[Any]] = None,
    passphrase: Optional[str] = None,
    label: str = "",
    metadata: Optional[Dict[str, Any]] = None,
) -> str:
    """Write a bundle to ``path`` and return the path."""
    report_json = report.model_dump_json(indent=2)
    manifest = {
        "bundle_version": BUNDLE_VERSION,
        "tool": "cache-control-analyzer",
        "tool_version": __version__,
        "created_at": time.time(),
        "label": label,
        "targets": [result.target for result in report.results],
        "findings": report.total_findings(),
        "overall_risk": report.overall_risk.value,
        "max_score": report.overall_score,
        "encrypted": bool(passphrase),
        "report_sha256": hashlib.sha256(report_json.encode("utf-8")).hexdigest(),
        "metadata": metadata or {},
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(MANIFEST, json.dumps(manifest, indent=2))
        archive.writestr(REPORT, report_json)
        for index, response in enumerate(responses or []):
            name = f"{RESPONSES_DIR}/{index:04d}.json"
            payload = response.model_dump_json(indent=2) if hasattr(response, "model_dump_json") else json.dumps(response)
            archive.writestr(name, payload)
    data = buffer.getvalue()
    if passphrase:
        data = _encrypt(data, passphrase)
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def read_bundle(path: str, passphrase: Optional[str] = None) -> Dict[str, Any]:
    """Return ``{"manifest": ..., "report": Report, "responses": [...]}``."""
    with open(path, "rb") as fh:
        data = fh.read()
    if data.startswith(b"CCAENC1"):
        if not passphrase:
            raise ValidationError("This bundle is encrypted; a passphrase is required.")
        data = _decrypt(data, passphrase)
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ValidationError(f"{path} is not a valid .cca bundle.") from exc
    names = set(archive.namelist())
    if MANIFEST not in names or REPORT not in names:
        raise ValidationError("Bundle is missing manifest.json or report.json.")
    manifest = json.loads(archive.read(MANIFEST).decode("utf-8"))
    report_json = archive.read(REPORT).decode("utf-8")
    if manifest.get("report_sha256") and hashlib.sha256(report_json.encode("utf-8")).hexdigest() != manifest["report_sha256"]:
        raise ValidationError("Bundle integrity check failed (report.json hash mismatch).")
    responses = []
    for name in sorted(n for n in names if n.startswith(RESPONSES_DIR + "/")):
        responses.append(json.loads(archive.read(name).decode("utf-8")))
    return {"manifest": manifest, "report": Report.model_validate_json(report_json), "responses": responses}


def bundle_summary(path: str, passphrase: Optional[str] = None) -> str:
    data = read_bundle(path, passphrase)
    manifest = data["manifest"]
    return (
        f"Bundle: {path}\n"
        f"  Created : {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(manifest.get('created_at', 0)))}\n"
        f"  Tool    : v{manifest.get('tool_version')}  Encrypted: {manifest.get('encrypted')}\n"
        f"  Targets : {len(manifest.get('targets', []))}  Findings: {manifest.get('findings')}  "
        f"Risk: {manifest.get('overall_risk')}  Max score: {manifest.get('max_score')}"
    )
