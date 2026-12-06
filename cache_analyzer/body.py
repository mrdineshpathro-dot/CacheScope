"""
Response-body inspection: personal data, secrets, and structure.

Everything reported from a body is redacted before it leaves this module:
findings carry the *kind* and a masked sample, never the raw value.
Body analysis is opt-in and bounded by the fetcher's body cap.
"""
from __future__ import annotations

import json
import re
from typing import Dict, List, Optional, Tuple

from cache_analyzer.models import BodyScan, HttpResponse, PiiMatch
from cache_analyzer.utils.redaction import luhn, mask

MAX_SCAN_BYTES = 512 * 1024
MAX_MATCHES_PER_KIND = 50
MAX_JSON_NODES = 2000
MAX_JSON_DEPTH = 6

SENSITIVE_JSON_KEYS = {
    "email", "e_mail", "mail", "password", "passwd", "pwd", "token", "access_token",
    "refresh_token", "id_token", "secret", "client_secret", "api_key", "apikey",
    "ssn", "social_security", "credit_card", "card_number", "cardnumber", "cvv", "cvc",
    "iban", "account_number", "routing_number", "balance", "phone", "phone_number",
    "mobile", "dob", "date_of_birth", "birth_date", "address", "street_address",
    "session", "session_id", "sessionid", "csrf", "xsrf", "otp", "mfa_code",
    "tax_id", "national_id", "passport", "license_number", "salary", "income",
    "latitude", "longitude", "lat", "lng", "geo",
}

_PATTERNS: List[Tuple[str, re.Pattern, str, int]] = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "MEDIUM", 2),
    ("phone", re.compile(r"(?<![\w.])\+?\d[\d\s().-]{7,16}\d(?![\w.])"), "LOW", 1),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "HIGH", 4),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "HIGH", 3),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "HIGH", 4),
    ("private_key", re.compile(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----"), "HIGH", 4),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]{16,}=*"), "HIGH", 3),
    ("api_key", re.compile(r"(?i)\b(?:api[_-]?key|secret|token|client_secret)\b\s*[:=]\s*['\"]?[A-Za-z0-9\-._]{12,}"), "HIGH", 3),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"), "MEDIUM", 2),
]

_CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")


def _mask_email(value: str) -> str:
    local, _, domain = value.partition("@")
    return f"{local[:1]}***@{domain}"


def _mask_card(value: str) -> str:
    digits = [c for c in value if c.isdigit()]
    return "".join(digits[:4]) + "*" * max(0, len(digits) - 8) + "".join(digits[-4:])


def _mask_phone(value: str) -> str:
    digits = [c for c in value if c.isdigit()]
    return "+" + "*" * max(0, len(digits) - 2) + "".join(digits[-2:])


def _mask_generic(value: str) -> str:
    return mask(value, 4) + "…"


_MASKERS: Dict[str, callable] = {
    "email": _mask_email,
    "credit_card": _mask_card,
    "phone": _mask_phone,
    "ssn": lambda v: "***-**-" + v[-4:],
}


def _scan_pii(text: str) -> List[PiiMatch]:
    matches: List[PiiMatch] = []
    for kind, pattern, severity, _weight in _PATTERNS:
        found = pattern.findall(text)
        if kind == "phone":
            # Phone regex is broad; require at least 9 digits and a plausible shape.
            found = [f for f in found if len(re.sub(r"\D", "", f)) >= 9]
        if not found:
            continue
        masker = _MASKERS.get(kind, _mask_generic)
        samples = []
        for value in found[:3]:
            sample = masker(value if isinstance(value, str) else str(value))
            if sample not in samples:
                samples.append(sample)
        matches.append(PiiMatch(kind=kind, count=len(found), samples=samples, severity=severity))

    cards = [candidate for candidate in _CARD_RE.findall(text) if luhn(candidate)]
    if cards:
        samples = []
        for value in cards[:3]:
            sample = _mask_card(value)
            if sample not in samples:
                samples.append(sample)
        matches.append(PiiMatch(kind="credit_card", count=len(cards), samples=samples, severity="HIGH"))
    return matches


def _walk_json(node, path: str, hits: List[str], depth: int = 0, counter: Optional[List[int]] = None) -> None:
    counter = counter if counter is not None else [0]
    if depth > MAX_JSON_DEPTH or counter[0] > MAX_JSON_NODES:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            counter[0] += 1
            key_text = str(key)
            child_path = f"{path}.{key_text}" if path else key_text
            if key_text.lower().replace("-", "_") in SENSITIVE_JSON_KEYS:
                hits.append(child_path)
            _walk_json(value, child_path, hits, depth + 1, counter)
    elif isinstance(node, list):
        for index, value in enumerate(node[:50]):
            counter[0] += 1
            _walk_json(value, f"{path}[{index}]", hits, depth + 1, counter)


def _scan_structured(text: str, content_type: Optional[str], url: str = "") -> List[str]:
    notes: List[str] = []
    stripped = text.lstrip()
    looks_json = (content_type or "").lower().endswith(("json", "+json")) or stripped[:1] in "{["
    if looks_json and stripped[:1] in "{[":
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            data = None
        if data is not None:
            hits: List[str] = []
            _walk_json(data, "", hits)
            if hits:
                unique = sorted(set(hits))[:8]
                notes.append("JSON response contains identity/sensitive fields: " + ", ".join(unique))
            graphql_path = "/graphql" in (url or "").lower()
            if isinstance(data, dict) and "data" in data and (
                "errors" in data or "extensions" in data or graphql_path
            ):
                notes.append("Response has a GraphQL-shaped JSON envelope")
            if isinstance(data, dict) and "errors" in data and isinstance(data.get("errors"), list):
                notes.append("JSON response contains an 'errors' array (may include internal detail)")

    lowered_ct = (content_type or "").lower()
    if "html" in lowered_ct or "<html" in text[:2000].lower() or "<form" in text[:4000].lower():
        password_inputs = 0
        post_forms = 0
        cc_fields = 0
        try:
            from bs4 import BeautifulSoup  # type: ignore

            soup = BeautifulSoup(text[:MAX_SCAN_BYTES], "html.parser")
            password_inputs = len(soup.select('input[type="password"], input[type=password]'))
            post_forms = len(soup.select("form[method=post], form[method=POST], form[method='post']"))
            cc_fields = len(soup.select('[autocomplete="cc-number"], [autocomplete="cc-csc"], [autocomplete="cc-exp"]'))
        except Exception:  # noqa: BLE001 - fall back to regex when bs4 is unavailable
            password_inputs = len(re.findall(r"<input[^>]+type\s*=\s*['\"]?password", text, re.I))
            post_forms = len(re.findall(r"<form[^>]+method\s*=\s*['\"]?post", text, re.I))
            cc_fields = len(re.findall(r"autocomplete\s*=\s*['\"]?cc-(?:number|csc|exp)", text, re.I))
        if password_inputs:
            notes.append(f"HTML contains {password_inputs} password input field(s)")
        if post_forms:
            notes.append(f"HTML contains {post_forms} POST form(s)")
        if cc_fields:
            notes.append(f"HTML contains {cc_fields} payment-card autocomplete field(s)")
    return notes


def scan_body(response: HttpResponse, max_bytes: int = MAX_SCAN_BYTES) -> BodyScan:
    """Scan a response body for PII, secrets and sensitive structure."""
    scan = BodyScan()
    body = response.body
    if not body:
        return scan
    raw = body.encode("utf-8", "replace")
    scan.scanned_bytes = len(raw)
    truncated = response.body_truncated or len(raw) > max_bytes
    scan.truncated = truncated
    text = raw[:max_bytes].decode("utf-8", "replace")

    scan.pii = _scan_pii(text)
    scan.structured = _scan_structured(text, response.content_type, response.final_url or response.url)

    score = 0
    weights = {kind: weight for kind, _pattern, _sev, weight in _PATTERNS}
    weights["credit_card"] = 4
    for match in scan.pii:
        score += weights.get(match.kind, 1)
        scan.reasons.append(f"Body contains {match.count} {match.kind.replace('_', ' ')} pattern(s)")
    for note in scan.structured:
        score += 3 if "password" in note or "payment" in note else 2
        scan.reasons.append(note)
    if truncated:
        scan.reasons.append("Body was truncated; the scan covered only the first "
                            f"{scan.scanned_bytes if not response.body_truncated else max_bytes} bytes")
    scan.score = min(score, 10)
    return scan
