"""
HTTP date parsing and freshness helpers (RFC 9110 §5.6.7, RFC 9111 §4.2).
"""
from __future__ import annotations

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Optional


def parse_http_date(value: Optional[str]) -> Optional[datetime]:
    """Parse an HTTP-date (IMF-fixdate, RFC 850, or asctime) into an aware UTC datetime.

    Returns ``None`` for missing or malformed values -- callers treat that
    as "unusable validator" rather than raising.
    """
    if not value or not isinstance(value, str):
        return None
    try:
        dt = parsedate_to_datetime(value.strip())
    except (TypeError, ValueError, IndexError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def format_duration(seconds: Optional[float]) -> str:
    """Render a number of seconds as a compact human string (e.g. ``1h 5m``)."""
    if seconds is None:
        return "unknown"
    seconds = int(seconds)
    if seconds < 0:
        return f"-{format_duration(-seconds)}"
    if seconds < 60:
        return f"{seconds}s"
    units = (("d", 86400), ("h", 3600), ("m", 60), ("s", 1))
    parts = []
    remaining = seconds
    for label, size in units:
        if remaining >= size:
            count, remaining = divmod(remaining, size)
            parts.append(f"{count}{label}")
        if len(parts) == 2:
            break
    return " ".join(parts) or "0s"


def to_iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).isoformat()
