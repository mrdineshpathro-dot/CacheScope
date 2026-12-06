"""
Parsing layer: turns raw input (Cache-Control header strings, raw HTTP
responses, header files, JSON files) into normalized, typed models
(`CachePolicy`, `HttpResponse`).

This module performs no network I/O.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from cache_analyzer.models import (
    CacheEvidence,
    CachePolicy,
    CacheStatusEntry,
    Freshness,
    HttpRequest,
    HttpResponse,
    RedirectHop,
)
from cache_analyzer.utils.dates import now_utc, parse_http_date
from cache_analyzer.utils.http import (
    guess_content_length,
    guess_content_type,
    parse_all_cookies,
    parse_raw_headers,
    parse_status_line,
    split_header_body,
)
from cache_analyzer.utils.validators import ValidationError, validate_file_path

# Directives that take a numeric/quoted parameter rather than being a bare flag.
_PARAMETERIZED_DIRECTIVES = {
    "max-age",
    "s-maxage",
    "stale-while-revalidate",
    "stale-if-error",
}

# RFC 9111 §3: status codes that are heuristically cacheable.
HEURISTICALLY_CACHEABLE_STATUS = {200, 203, 204, 206, 300, 301, 308, 404, 405, 410, 414, 501}

# RFC 9111 §4.2.2: caches should not use a heuristic lifetime above 24 hours.
HEURISTIC_MAX_SECONDS = 86400


def parse_cache_control(value: Optional[str]) -> Dict[str, Optional[str]]:
    """Parse a Cache-Control header value into a dict of directives.

    Handles:
      * multiple comma-separated directives
      * directive parameters (max-age=600)
      * quoted parameter values ("no-cache"="Set-Cookie")
      * duplicate directives (last one wins, but parsing never raises)
      * irregular whitespace / casing
      * malformed / trailing commas
    """
    return parse_cache_control_detailed(value)[0]


def parse_cache_control_detailed(value: Optional[str]) -> Tuple[Dict[str, Optional[str]], List[str]]:
    """Like :func:`parse_cache_control` but also reports duplicated directive names."""
    directives: Dict[str, Optional[str]] = {}
    duplicates: List[str] = []
    if not value:
        return directives, duplicates

    for raw_token in _split_respecting_quotes(value, ","):
        token = raw_token.strip()
        if not token:
            continue
        if "=" in token:
            name, _, param = token.partition("=")
            name = name.strip().lower()
            param = param.strip()
            if len(param) >= 2 and param[0] == '"' and param[-1] == '"':
                param = param[1:-1]
            if not name:
                continue
            parsed: Optional[str] = param
        else:
            name = token.lower()
            if not name:
                continue
            parsed = None
        if name in directives and name not in duplicates:
            duplicates.append(name)
        directives[name] = parsed

    return directives, duplicates


def _split_respecting_quotes(value: str, delimiter: str) -> List[str]:
    tokens: List[str] = []
    current = []
    in_quotes = False
    for ch in value:
        if ch == '"':
            in_quotes = not in_quotes
            current.append(ch)
        elif ch == delimiter and not in_quotes:
            tokens.append("".join(current))
            current = []
        else:
            current.append(ch)
    tokens.append("".join(current))
    return tokens


def _safe_int(value: Optional[str]) -> Optional[int]:
    if value is None:
        return None
    try:
        return int(value.strip())
    except (ValueError, AttributeError):
        return None


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
    return value


def parse_cache_status(value: Optional[str]) -> List[CacheStatusEntry]:
    """Parse an RFC 9211 ``Cache-Status`` (or ``Proxy-Status``) field value.

    Example::

        Cache-Status: "Cloudflare"; hit; ttl=300, "Edge"; fwd=uri-miss
    """
    entries: List[CacheStatusEntry] = []
    if not value:
        return entries
    for raw_entry in _split_respecting_quotes(value, ","):
        entry = raw_entry.strip()
        if not entry:
            continue
        parts = [p.strip() for p in _split_respecting_quotes(entry, ";") if p.strip()]
        if not parts:
            continue
        name = _unquote(parts[0])
        params: Dict[str, str] = {}
        for part in parts[1:]:
            if "=" in part:
                key, _, val = part.partition("=")
                params[key.strip().lower()] = _unquote(val)
            else:
                params[part.strip().lower()] = ""
        entries.append(CacheStatusEntry(cache_name=name, params=params))
    return entries


def _ci_get(headers: Dict[str, str], name: str) -> Optional[str]:
    lowered = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    return None


def detect_cache_evidence(
    headers: Dict[str, str],
    cache_status: List[CacheStatusEntry],
) -> CacheEvidence:
    """Classify who served the response from observable headers."""
    evidence = CacheEvidence()
    state = "unknown"
    sources: List[str] = []

    def promote(new_state: str, source: str) -> None:
        nonlocal state
        priority = {"unknown": 0, "miss": 1, "hit": 2, "stale": 3}
        if priority.get(new_state, 0) > priority.get(state, 0):
            state = new_state
        if source not in sources:
            sources.append(source)

    for entry in cache_status:
        evidence.shared = True
        if entry.hit:
            promote("hit", "Cache-Status")
        if entry.stale:
            promote("stale", "Cache-Status")
        if entry.miss:
            promote("miss", "Cache-Status")
        if entry.ttl is not None and evidence.ttl is None:
            evidence.ttl = entry.ttl
        evidence.details.append(f"Cache-Status: {entry.describe()}")

    x_cache = _ci_get(headers, "X-Cache")
    if x_cache:
        upper = x_cache.upper()
        evidence.shared = True
        if "HIT" in upper:
            promote("hit", "X-Cache")
        elif "STALE" in upper or "EXPIRED" in upper:
            promote("stale", "X-Cache")
        elif "MISS" in upper:
            promote("miss", "X-Cache")
        evidence.details.append(f"X-Cache: {x_cache}")

    cf_status = _ci_get(headers, "CF-Cache-Status")
    if cf_status:
        upper = cf_status.strip().upper()
        evidence.shared = True
        mapping = {
            "HIT": "hit",
            "STALE": "stale",
            "EXPIRED": "stale",
            "REVALIDATED": "hit",
            "MISS": "miss",
            "DYNAMIC": "miss",
            "BYPASS": "miss",
        }
        if upper in mapping:
            promote(mapping[upper], "CF-Cache-Status")
        evidence.details.append(f"CF-Cache-Status: {cf_status}")

    for name in ("X-Cache-Status", "X-Proxy-Cache", "X-Fastly-Cache", "X-Cache-Result"):
        value = _ci_get(headers, name)
        if not value:
            continue
        upper = value.upper()
        evidence.shared = True
        if "HIT" in upper:
            promote("hit", name)
        elif "STALE" in upper or "EXPIRED" in upper:
            promote("stale", name)
        elif "MISS" in upper:
            promote("miss", name)
        evidence.details.append(f"{name}: {value}")

    hits = _safe_int(_ci_get(headers, "X-Cache-Hits"))
    if hits is not None:
        evidence.shared = True
        if hits > 0:
            promote("hit", "X-Cache-Hits")
        evidence.details.append(f"X-Cache-Hits: {hits}")

    age = _safe_int(_ci_get(headers, "Age"))
    if age is not None:
        evidence.age = age
        if age > 0:
            evidence.shared = True
            promote("hit", "Age")
            evidence.details.append(f"Age: {age} (response was served from a cache)")

    via = _ci_get(headers, "Via")
    if via:
        evidence.shared = True
        evidence.details.append(f"Via: {via}")

    for name in ("X-Served-By", "X-Varnish", "X-Amz-Cf-Pop", "X-Amz-Cf-Id", "X-Azure-Ref", "CF-RAY", "X-Akamai-Transformed"):
        if _ci_get(headers, name):
            evidence.shared = True
            sources.append(name)

    evidence.state = state
    evidence.sources = sources
    return evidence


def compute_freshness(
    headers: Dict[str, str],
    directives: Dict[str, Optional[str]],
    status_code: int,
    now: Optional[datetime] = None,
) -> Freshness:
    """Compute the freshness lifetime and remaining freshness (RFC 9111 §4.2)."""
    now = now or now_utc()
    freshness = Freshness()
    age = _safe_int(_ci_get(headers, "Age"))
    freshness.age = age

    date_dt = parse_http_date(_ci_get(headers, "Date"))
    expires_dt = parse_http_date(_ci_get(headers, "Expires"))
    last_modified_dt = parse_http_date(_ci_get(headers, "Last-Modified"))

    if "no-store" in directives:
        freshness.source = "none"
        freshness.lifetime = 0
        freshness.remaining = 0
        freshness.is_fresh = False
        freshness.notes.append("no-store: the response must not be stored by any cache.")
        return freshness

    max_age = _safe_int(directives.get("max-age"))
    s_maxage = _safe_int(directives.get("s-maxage"))

    if max_age is not None and max_age >= 0:
        freshness.lifetime = max_age
        freshness.source = "max-age"
    elif s_maxage is not None and s_maxage >= 0:
        freshness.lifetime = s_maxage
        freshness.source = "s-maxage"
    elif expires_dt is not None:
        base = date_dt or now
        lifetime = int((expires_dt - base).total_seconds())
        freshness.lifetime = max(lifetime, 0)
        freshness.source = "expires"
        if date_dt is None:
            freshness.notes.append("No Date header: Expires was compared with the local clock.")
    elif (
        last_modified_dt is not None
        and status_code in HEURISTICALLY_CACHEABLE_STATUS
        and "no-cache" not in directives
    ):
        base = date_dt or now
        since_modified = max((base - last_modified_dt).total_seconds(), 0)
        lifetime = int(min(since_modified * 0.1, HEURISTIC_MAX_SECONDS))
        freshness.lifetime = lifetime
        freshness.source = "heuristic"
        freshness.heuristic = True
        freshness.notes.append(
            "No explicit lifetime: caches may apply heuristic freshness "
            "(RFC 9111 §4.2.2 suggests 10% of the time since Last-Modified, capped at 24h)."
        )
    else:
        freshness.source = "none"
        freshness.lifetime = None
        freshness.notes.append("No freshness information: caches must revalidate or treat the response as stale.")

    if freshness.lifetime is not None:
        if age is None and date_dt is not None:
            apparent_age = max(int((now - date_dt).total_seconds()), 0)
            freshness.age = apparent_age
        if freshness.age is not None:
            freshness.remaining = freshness.lifetime - freshness.age
            freshness.is_fresh = freshness.remaining > 0
        else:
            freshness.remaining = freshness.lifetime
            freshness.is_fresh = freshness.lifetime > 0

    if "no-cache" in directives:
        freshness.notes.append("no-cache: stored responses must be revalidated before reuse.")
    if "must-revalidate" in directives or "proxy-revalidate" in directives:
        freshness.notes.append("must-revalidate/proxy-revalidate: stale responses may not be served.")
    return freshness


def build_cache_policy(
    headers: Dict[str, str],
    now: Optional[datetime] = None,
    status_code: Optional[int] = None,
) -> CachePolicy:
    """Build a CachePolicy from a case-insensitive headers mapping."""
    raw_cc = _ci_get(headers, "Cache-Control")
    directives, duplicates = parse_cache_control_detailed(raw_cc)
    cache_status = parse_cache_status(_ci_get(headers, "Cache-Status"))
    if status_code is None:
        status_code = _safe_int(_ci_get(headers, ":status")) or 200

    policy = CachePolicy(
        raw_cache_control=raw_cc,
        directives=directives,
        duplicate_directives=duplicates,
        pragma=_ci_get(headers, "Pragma"),
        expires=_ci_get(headers, "Expires"),
        date=_ci_get(headers, "Date"),
        age=_safe_int(_ci_get(headers, "Age")),
        etag=_ci_get(headers, "ETag"),
        vary=_ci_get(headers, "Vary"),
        last_modified=_ci_get(headers, "Last-Modified"),
        surrogate_control=_ci_get(headers, "Surrogate-Control"),
        cdn_cache_control=_ci_get(headers, "CDN-Cache-Control"),
        cloudflare_cdn_cache_control=_ci_get(headers, "Cloudflare-CDN-Cache-Control"),
        targeted_cache_control=_ci_get(headers, "Targeted-Cache-Control"),
        surrogate_key=_ci_get(headers, "Surrogate-Key") or _ci_get(headers, "X-Surrogate-Key"),
        x_cache_key=_ci_get(headers, "X-Cache-Key"),
        cf_edge_cache=_ci_get(headers, "CF-Edge-Cache"),
        x_accel_expires=_ci_get(headers, "X-Accel-Expires"),
        x_proxy_cache=_ci_get(headers, "X-Proxy-Cache"),
        cache_status=cache_status,
        proxy_status=_ci_get(headers, "Proxy-Status"),
    )
    policy.evidence = detect_cache_evidence(headers, cache_status)
    policy.freshness = compute_freshness(headers, directives, status_code, now=now)
    return policy


def response_from_headers_dict(
    url: str,
    headers: Dict[str, str],
    status_code: int = 200,
    body: Optional[str] = None,
    source: str = "headers_file",
    request: Optional[HttpRequest] = None,
) -> HttpResponse:
    cookies = parse_all_cookies(headers)
    return HttpResponse(
        url=url,
        final_url=url,
        status_code=status_code,
        headers=headers,
        body=body,
        content_type=guess_content_type(headers),
        content_length=guess_content_length(headers, body),
        server=headers.get("Server") or headers.get("server"),
        cookies=cookies,
        source=source,
        request=request,
    )


def parse_response_text(
    raw_text: str,
    url: str = "local://pasted-response",
    source: str = "raw_response",
    request: Optional[HttpRequest] = None,
) -> HttpResponse:
    """Parse a raw HTTP response (status line + headers + optional body) from text."""
    header_lines, body = split_header_body(raw_text)

    status_code = 200
    http_version = None
    reason = None

    if header_lines and header_lines[0].strip().upper().startswith("HTTP/"):
        http_version, parsed_status, reason = parse_status_line(header_lines[0])
        if parsed_status:
            status_code = parsed_status
        header_lines = header_lines[1:]

    headers = parse_raw_headers(header_lines)
    response = response_from_headers_dict(
        url, headers, status_code=status_code, body=body, source=source, request=request
    )
    response.http_version = http_version
    response.reason = reason
    response.raw_header_lines = header_lines
    return response


def parse_headers_file(path: str, url: str = "local://headers-file") -> HttpResponse:
    """Parse a plain text file containing one 'Name: Value' header per line.

    An optional leading HTTP status line is also supported.
    """
    validate_file_path(path)
    with open(path, encoding="utf-8", errors="replace") as fh:
        content = fh.read()

    lines = content.replace("\r\n", "\n").split("\n")
    status_code = 200
    http_version = None
    reason = None

    if lines and lines[0].strip().upper().startswith("HTTP/"):
        http_version, parsed_status, reason = parse_status_line(lines[0])
        if parsed_status:
            status_code = parsed_status
        lines = lines[1:]

    headers = parse_raw_headers(lines)
    response = response_from_headers_dict(url, headers, status_code=status_code, source="headers_file")
    response.http_version = http_version
    response.reason = reason
    response.raw_header_lines = lines
    return response


def parse_raw_response_file(path: str, url: str = "local://raw-response") -> HttpResponse:
    """Parse a raw HTTP response (status line + headers + optional body)."""
    validate_file_path(path)
    with open(path, encoding="utf-8", errors="replace") as fh:
        content = fh.read()
    response = parse_response_text(content, url=url, source="raw_response")
    return response


def parse_json_response_file(path: str) -> HttpResponse:
    """Parse a JSON description of an HTTP response.

    Expected (flexible) schema::

        {
          "url": "https://example.com/account",
          "status_code": 200,
          "headers": {"Cache-Control": "public, max-age=600", ...},
          "body": "...optional...",
          "redirect_chain": [{"url": "...", "status_code": 301}],
          "request": {"method": "GET", "headers": {"Authorization": "Bearer ..."}}
        }
    """
    validate_file_path(path)
    with open(path, encoding="utf-8", errors="replace") as fh:
        try:
            data = json.load(fh)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"Invalid JSON in {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ValidationError("JSON response file must contain a top-level object.")

    url = data.get("url") or "local://json-input"
    headers = data.get("headers") or {}
    if not isinstance(headers, dict):
        raise ValidationError("'headers' field must be an object of name/value pairs.")
    headers = {str(k): str(v) for k, v in headers.items()}

    status_code = int(data.get("status_code", 200) or 200)
    body = data.get("body")
    redirect_chain_raw = data.get("redirect_chain") or []
    redirect_chain = [
        RedirectHop(
            url=str(hop.get("url", "")),
            status_code=int(hop.get("status_code", 0)),
            headers={str(k): str(v) for k, v in (hop.get("headers") or {}).items()},
        )
        for hop in redirect_chain_raw
        if isinstance(hop, dict)
    ]

    request = None
    request_raw = data.get("request")
    if isinstance(request_raw, dict):
        request = HttpRequest(
            method=str(request_raw.get("method", "GET")).upper(),
            url=str(request_raw.get("url", url)),
            headers={str(k): str(v) for k, v in (request_raw.get("headers") or {}).items()},
            cookies={str(k): str(v) for k, v in (request_raw.get("cookies") or {}).items()},
        )

    response = response_from_headers_dict(
        url, headers, status_code=status_code, body=body, source="json", request=request
    )
    response.final_url = data.get("final_url", url)
    response.http_version = data.get("http_version")
    response.reason = data.get("reason")
    response.redirect_chain = redirect_chain
    response.response_time_seconds = data.get("response_time_seconds")
    response.tls_version = data.get("tls_version")
    response.tls_cipher = data.get("tls_cipher")
    return response
