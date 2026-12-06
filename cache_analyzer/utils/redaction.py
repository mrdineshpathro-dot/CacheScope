"""
Redaction helpers.

Everything that can leave the process -- logs, reports, evidence strings,
exported bundles -- passes through here so that credentials and personal
data are never echoed back to the operator or a third party.
"""
from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-token",
    "x-amz-security-token",
    "x-goog-api-key",
}

SENSITIVE_QUERY_KEYS = {
    "token", "access_token", "id_token", "refresh_token", "api_key", "apikey",
    "key", "password", "passwd", "pwd", "secret", "client_secret", "session",
    "sessionid", "session_id", "sid", "code", "auth", "authorization",
    "signature", "sig", "otp", "mfa", "ticket", "assertion", "saml",
}

_PATTERNS = [
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/=]{8,}"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)(password|passwd|pwd|secret|api[_-]?key|token|authorization)\s*[:=]\s*['\"]?[^\s'\"&,;]{3,}"),
     r"\1=[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "[REDACTED_JWT]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"\b(?:\d[ -]*?){13,19}\b"), "[REDACTED_CARD]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
]


def mask(value: Optional[str], keep: int = 4) -> str:
    """Mask a secret, keeping only a short prefix for correlation."""
    if value is None:
        return ""
    text = str(value)
    if len(text) <= keep:
        return "*" * len(text)
    return text[:keep] + "*" * min(8, len(text) - keep)


def luhn(number: str) -> bool:
    """Return True if the digits of ``number`` satisfy the Luhn checksum."""
    digits = [int(c) for c in number if c.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def redact_text(text: Optional[str]) -> str:
    """Scrub common secret and PII shapes from free text."""
    if not text:
        return text or ""
    out = text
    for pattern, replacement in _PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def redact_header(name: str, value: str) -> str:
    """Redact a header value when the header name is sensitive."""
    if name.lower() in SENSITIVE_HEADERS:
        return f"[REDACTED:{mask(value, 3)}]"
    return redact_text(value)


def redact_headers(headers: Dict[str, str]) -> Dict[str, str]:
    return {name: redact_header(name, value) for name, value in headers.items()}


def redact_url(url: Optional[str]) -> str:
    """Mask sensitive query-string values in a URL."""
    if not url:
        return url or ""
    try:
        parts = urlsplit(url)
    except ValueError:
        return redact_text(url)
    if not parts.query:
        return redact_text(url)
    query = []
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        query.append((key, "[REDACTED]" if key.lower() in SENSITIVE_QUERY_KEYS else value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


def sensitive_query_keys(url: Optional[str]) -> List[str]:
    """Return the sensitive query-parameter names present in a URL."""
    if not url:
        return []
    try:
        pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    except ValueError:
        return []
    return sorted({key for key, _ in pairs if key.lower() in SENSITIVE_QUERY_KEYS})


def redact_lines(lines: Iterable[str]) -> List[str]:
    return [redact_text(line) for line in lines]
