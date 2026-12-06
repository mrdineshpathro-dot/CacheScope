"""
Input validation helpers.

These helpers are intentionally conservative: anything that cannot be
clearly validated is rejected rather than silently "fixed", since this
tool is meant to be used safely against systems the user is authorized
to test.
"""
from __future__ import annotations

import os
import re
from urllib.parse import urlparse

_ALLOWED_SCHEMES = {"http", "https"}

# Private / loopback / link-local ranges that we warn about by default.
# We do not hard-block these because authorized lab testing (e.g. against
# localhost or an internal staging host) is a legitimate use case, but we
# surface a clear warning so users are aware of what they are scanning.
_PRIVATE_HOST_PATTERNS = [
    re.compile(r"^localhost$", re.IGNORECASE),
    re.compile(r"^127\."),
    re.compile(r"^10\."),
    re.compile(r"^192\.168\."),
    re.compile(r"^172\.(1[6-9]|2\d|3[0-1])\."),
    re.compile(r"^0\.0\.0\.0$"),
    re.compile(r"^\[?::1\]?$"),
]


class ValidationError(ValueError):
    """Raised when user-supplied input fails validation."""


def validate_url(url: str) -> str:
    """Validate a URL is well-formed and uses an allowed scheme.

    Returns the normalized URL string, or raises ValidationError.
    """
    if not url or not isinstance(url, str):
        raise ValidationError("URL must be a non-empty string.")

    url = url.strip()
    parsed = urlparse(url)

    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        raise ValidationError(
            f"Unsupported URL scheme '{parsed.scheme}'. Only http/https are allowed."
        )
    if not parsed.netloc:
        raise ValidationError(f"URL is missing a host: {url!r}")

    return url


def is_private_host(url: str) -> bool:
    """Best-effort check for private/loopback hosts (for warnings only)."""
    try:
        host = urlparse(url).hostname or ""
    except ValueError:
        return False
    return any(pattern.search(host) for pattern in _PRIVATE_HOST_PATTERNS)


def sanitize_filename(name: str) -> str:
    """Sanitize a filename to prevent path traversal / unsafe characters."""
    if not name:
        return "output"
    # Strip any directory components to prevent path traversal.
    name = os.path.basename(name)
    name = name.replace("\x00", "")
    name = re.sub(r"[^A-Za-z0-9._\-]", "_", name)
    name = name.lstrip(".")  # avoid hidden files / relative traversal tricks
    return name or "output"


def safe_output_path(path: str, base_dir: str = "output") -> str:
    """Resolve an output path and sanitize its filename.

    * A plain filename (``report.json``) is written inside ``base_dir``.
    * A relative path with directories (``reports/run1.json``) is honored
      relative to the current directory, with ``..`` components stripped so
      the path cannot climb out of the working directory.
    * An absolute directory is used as given.

    The filename itself is always sanitized (no separators, no unsafe
    characters, no leading dot).
    """
    base_dir_abs = os.path.abspath(base_dir)
    directory, filename = os.path.split(path)
    filename = sanitize_filename(filename)

    if not directory:
        final_dir = base_dir_abs
    elif os.path.isabs(directory):
        final_dir = os.path.abspath(directory)
    else:
        # Normalize and strip '..' escape attempts.
        normalized = os.path.normpath(directory)
        parts = [p for p in normalized.split(os.sep) if p not in ("..", "")]
        final_dir = os.path.abspath(os.path.join(os.getcwd(), *parts)) if parts else base_dir_abs

    os.makedirs(final_dir, exist_ok=True)
    return os.path.join(final_dir, filename)


def validate_file_path(path: str) -> str:
    """Validate that a local input file path exists and is a regular file."""
    if not path or not isinstance(path, str):
        raise ValidationError("File path must be a non-empty string.")
    if not os.path.isfile(path):
        raise ValidationError(f"File not found: {path}")
    return path


SAFE_METHODS = {"GET", "HEAD"}


def validate_method(method: str) -> str:
    """Only GET and HEAD are permitted -- this tool is passive and read-only."""
    normalized = (method or "").upper().strip()
    if normalized not in SAFE_METHODS:
        raise ValidationError(
            f"Unsupported HTTP method '{method}'. Only GET and HEAD are permitted "
            "(this tool performs passive, read-only analysis)."
        )
    return normalized


def parse_header_arg(raw: str) -> tuple:
    """Parse a ``Name: value`` CLI header argument into a (name, value) pair."""
    if not raw or ":" not in raw:
        raise ValidationError(f"Invalid header '{raw}'. Expected 'Name: value'.")
    name, _, value = raw.partition(":")
    name = name.strip()
    value = value.strip()
    if not name or any(ch in name for ch in " \t\r\n"):
        raise ValidationError(f"Invalid header name in '{raw}'.")
    return name, value


def parse_cookie_arg(raw: str) -> tuple:
    """Parse a ``name=value`` CLI cookie argument."""
    if not raw or "=" not in raw:
        raise ValidationError(f"Invalid cookie '{raw}'. Expected 'name=value'.")
    name, _, value = raw.partition("=")
    name = name.strip()
    if not name:
        raise ValidationError(f"Invalid cookie '{raw}'. Expected 'name=value'.")
    return name, value.strip()


def validate_proxy_url(proxy: str) -> str:
    """Validate a proxy URL (http/https/socks5 are accepted by httpx)."""
    if not proxy:
        raise ValidationError("Proxy URL must be a non-empty string.")
    parsed = urlparse(proxy.strip())
    if parsed.scheme.lower() not in {"http", "https", "socks5", "socks5h"} or not parsed.netloc:
        raise ValidationError(f"Invalid proxy URL '{proxy}'. Use http://, https:// or socks5://.")
    return proxy.strip()


def dedupe_preserve_order(items) -> list:
    seen = set()
    out = []
    for item in items:
        if item in seen:
            continue
        seen.add(item)
        out.append(item)
    return out
