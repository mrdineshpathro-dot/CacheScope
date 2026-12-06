"""
Offline input formats.

Importers turn captures from other tools into :class:`HttpResponse`
objects (with request context), so findings can be produced without
re-requesting the target:

* HAR (Chrome / Firefox / Edge DevTools, ZAP HAR export)
* Burp Suite XML item export
* OWASP ZAP JSON message export
* recorded fixtures (``--record-dir``) and directories of raw responses

Request-only importers (cURL, Postman, OpenAPI) return
:class:`RequestSpec` objects used to drive fetches or to build URL lists.
"""
from __future__ import annotations

import base64
import json
import os
import re
import shlex
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

from cache_analyzer.models import HttpRequest, HttpResponse
from cache_analyzer.parser import parse_response_text
from cache_analyzer.utils.data import load_structured
from cache_analyzer.utils.validators import ValidationError, validate_file_path

MAX_IMPORT_BYTES = 256 * 1024 * 1024
SAFE_METHODS = {"GET", "HEAD"}


class InputError(ValidationError):
    """Raised when an import file cannot be understood."""


def _read_text(path: str) -> str:
    validate_file_path(path)
    if os.path.getsize(path) > MAX_IMPORT_BYTES:
        raise InputError(f"{path} is larger than the {MAX_IMPORT_BYTES // (1024 * 1024)} MB import limit.")
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _headers_from_pairs(pairs: Iterable[Tuple[str, str]]) -> Dict[str, str]:
    """Build a headers dict, preserving multiple Set-Cookie values with a NUL sentinel."""
    headers: Dict[str, str] = {}
    set_cookies: List[str] = []
    for name, value in pairs:
        if name.lower() == "set-cookie":
            set_cookies.append(value)
            continue
        if name in headers:
            headers[name] = f"{headers[name]}, {value}"
        else:
            headers[name] = value
    if set_cookies:
        headers["Set-Cookie"] = "\x00".join(set_cookies)
    return headers


def _cookies_from_header(value: Optional[str]) -> Dict[str, str]:
    cookies: Dict[str, str] = {}
    for part in (value or "").split(";"):
        name, _, val = part.strip().partition("=")
        if name:
            cookies[name] = val
    return cookies


# ---------------------------------------------------------------------------
# HAR
# ---------------------------------------------------------------------------

def har_entries(
    path: str,
    *,
    methods: Tuple[str, ...] = ("GET", "HEAD"),
    unique: bool = True,
    include: Optional[str] = None,
    exclude: Optional[str] = None,
    max_body_bytes: int = 262_144,
) -> List[HttpResponse]:
    """Load a HAR file and return the responses for safe methods."""
    try:
        data = json.loads(_read_text(path))
    except json.JSONDecodeError as exc:
        raise InputError(f"Invalid HAR file {path}: {exc}") from exc
    entries = ((data or {}).get("log") or {}).get("entries")
    if not isinstance(entries, list):
        raise InputError(f"{path} does not look like a HAR file (missing log.entries).")

    include_re = re.compile(include, re.I) if include else None
    exclude_re = re.compile(exclude, re.I) if exclude else None
    responses: List[HttpResponse] = []
    seen = set()

    for entry in entries:
        request = entry.get("request") or {}
        response = entry.get("response") or {}
        method = str(request.get("method", "GET")).upper()
        url = str(request.get("url", ""))
        if method not in methods or not url:
            continue
        if include_re and not include_re.search(url):
            continue
        if exclude_re and exclude_re.search(url):
            continue
        if unique:
            key = (method, url)
            if key in seen:
                continue
            seen.add(key)

        req_headers = _headers_from_pairs(
            (str(h.get("name", "")), str(h.get("value", ""))) for h in (request.get("headers") or [])
        )
        resp_headers = _headers_from_pairs(
            (str(h.get("name", "")), str(h.get("value", ""))) for h in (response.get("headers") or [])
        )
        content = response.get("content") or {}
        body = content.get("text")
        if isinstance(body, str) and len(body) > max_body_bytes:
            body = body[:max_body_bytes]
        http_response = parse_response_text(
            _har_status_line(response) + "\r\n" + "\r\n".join(f"{k}: {v}" for k, v in resp_headers.items()) + "\r\n\r\n" + (body or ""),
            url=url,
            source="har",
            request=HttpRequest(
                method=method,
                url=url,
                headers=req_headers,
                cookies=_cookies_from_header(req_headers.get("Cookie") or req_headers.get("cookie")),
            ),
        )
        http_response.body_truncated = bool(content.get("compression"))
        responses.append(http_response)
    return responses


def _har_status_line(response: Dict[str, Any]) -> str:
    version = str(response.get("httpVersion") or "HTTP/1.1")
    if not version.upper().startswith("HTTP/"):
        version = "HTTP/1.1"
    return f"{version} {int(response.get('status') or 0)} {response.get('statusText') or ''}".rstrip()


# ---------------------------------------------------------------------------
# Burp Suite XML
# ---------------------------------------------------------------------------

def burp_items(path: str, *, methods: Tuple[str, ...] = ("GET", "HEAD")) -> List[HttpResponse]:
    """Load a Burp Suite XML item export."""
    try:
        root = ET.fromstring(_read_text(path))
    except ET.ParseError as exc:
        raise InputError(f"Invalid Burp XML {path}: {exc}") from exc

    responses: List[HttpResponse] = []
    for item in root.iter("item"):
        method = (item.findtext("method") or "GET").strip().upper()
        url = (item.findtext("url") or "").strip()
        if method not in methods or not url:
            continue
        request_el, response_el = item.find("request"), item.find("response")
        request_text = _decode_burp(request_el)
        response_text = _decode_burp(response_el)
        if not response_text:
            continue
        req_headers = _parse_request_block(request_text)
        http_response = parse_response_text(
            response_text,
            url=url,
            source="burp",
            request=HttpRequest(method=method, url=url, headers=req_headers, cookies=_cookies_from_header(req_headers.get("Cookie"))),
        )
        responses.append(http_response)
    return responses


def _decode_burp(element) -> str:
    if element is None or element.text is None:
        return ""
    if element.get("base64") == "true":
        try:
            return base64.b64decode(element.text).decode("utf-8", "replace")
        except (ValueError, TypeError):
            return ""
    return element.text


def _parse_request_block(text: str) -> Dict[str, str]:
    lines = text.replace("\r\n", "\n").split("\n")
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if not line.strip():
            break
        if ":" in line:
            name, _, value = line.partition(":")
            headers[name.strip()] = value.strip()
    return headers


# ---------------------------------------------------------------------------
# OWASP ZAP JSON messages
# ---------------------------------------------------------------------------

def zap_messages(path: str, *, methods: Tuple[str, ...] = ("GET", "HEAD")) -> List[HttpResponse]:
    """Load an OWASP ZAP JSON message export."""
    try:
        data = json.loads(_read_text(path))
    except json.JSONDecodeError as exc:
        raise InputError(f"Invalid ZAP JSON {path}: {exc}") from exc

    sites = data.get("site") if isinstance(data, dict) else None
    if sites is None:
        raise InputError(f"{path} does not look like a ZAP message export (missing 'site').")
    if isinstance(sites, dict):
        sites = [sites]

    responses: List[HttpResponse] = []
    for site in sites:
        for message in site.get("messages") or []:
            request = message.get("request") or {}
            response = message.get("response") or {}
            request_header = request.get("header") or ""
            response_header = response.get("header") or ""
            first_line = request_header.split("\r\n", 1)[0].split("\n", 1)[0]
            parts = first_line.split()
            if len(parts) < 2:
                continue
            method, url = parts[0].upper(), parts[1]
            if method not in methods or not url.startswith(("http://", "https://")):
                continue
            req_headers = _parse_request_block(request_header.replace("\r\n", "\n"))
            raw = response_header.replace("\r\n", "\n").rstrip("\n") + "\n\n" + (response.get("data") or "")
            responses.append(
                parse_response_text(
                    raw,
                    url=url,
                    source="zap",
                    request=HttpRequest(method=method, url=url, headers=req_headers, cookies=_cookies_from_header(req_headers.get("Cookie"))),
                )
            )
    return responses


# ---------------------------------------------------------------------------
# Request-only imports
# ---------------------------------------------------------------------------

@dataclass
class RequestSpec:
    url: str
    method: str = "GET"
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    follow_redirects: bool = True
    name: str = ""
    tags: List[str] = field(default_factory=list)
    secured: bool = False


_CURL_FLAGS_WITH_VALUE = {
    "-H", "--header", "-b", "--cookie", "-u", "--user", "-X", "--request",
    "-A", "--user-agent", "-e", "--referer", "--proxy", "--connect-timeout",
    "--max-time", "-o", "--output", "--data", "--data-raw", "--data-binary", "-d",
}


def parse_curl(command: str) -> RequestSpec:
    """Parse a ``curl`` command line into a :class:`RequestSpec`."""
    try:
        tokens = shlex.split(command.strip())
    except ValueError as exc:
        raise InputError(f"Cannot parse curl command: {exc}") from exc
    if not tokens or os.path.basename(tokens[0]) != "curl":
        raise InputError("Expected a command starting with 'curl'.")

    spec = RequestSpec(url="")
    headers: Dict[str, str] = {}
    cookies: Dict[str, str] = {}
    index = 1
    while index < len(tokens):
        token = tokens[index]
        value = tokens[index + 1] if index + 1 < len(tokens) else ""
        if token in ("-H", "--header"):
            name, _, header_value = value.partition(":")
            if name.strip():
                headers[name.strip()] = header_value.strip()
            index += 2
        elif token in ("-b", "--cookie"):
            cookies.update(_cookies_from_header(value))
            index += 2
        elif token in ("-u", "--user"):
            import base64 as _b64

            headers["Authorization"] = "Basic " + _b64.b64encode(value.encode("utf-8")).decode("ascii")
            index += 2
        elif token in ("-X", "--request"):
            spec.method = value.upper()
            index += 2
        elif token in ("-A", "--user-agent"):
            headers["User-Agent"] = value
            index += 2
        elif token in ("-e", "--referer"):
            headers["Referer"] = value
            index += 2
        elif token in ("-L", "--location"):
            spec.follow_redirects = True
            index += 1
        elif token in ("--compressed", "-s", "--silent", "-k", "--insecure", "-i", "--include", "-v", "--verbose", "-g"):
            index += 1
        elif token in ("--url",):
            spec.url = value
            index += 2
        elif token.startswith("-"):
            if token in _CURL_FLAGS_WITH_VALUE:
                index += 2
            else:
                index += 1
        else:
            if not spec.url:
                spec.url = token
            index += 1

    if not spec.url:
        raise InputError("No URL found in the curl command.")
    if spec.method not in SAFE_METHODS:
        raise InputError(f"Only GET and HEAD are supported (curl command requests {spec.method}).")
    spec.headers = headers
    spec.cookies = cookies
    return spec


def postman_requests(path: str) -> List[RequestSpec]:
    """Load a Postman collection (v2.x) and return its GET/HEAD requests."""
    data = load_structured(path)
    if not isinstance(data, dict) or "item" not in data:
        raise InputError(f"{path} does not look like a Postman collection.")
    variables = {str(v.get("key")): str(v.get("value", "")) for v in (data.get("variable") or []) if isinstance(v, dict)}

    def substitute(text: str) -> str:
        for key, value in variables.items():
            text = text.replace("{{" + key + "}}", value)
        return text

    specs: List[RequestSpec] = []

    def walk(items) -> None:
        for item in items or []:
            if not isinstance(item, dict):
                continue
            if "item" in item:
                walk(item.get("item"))
                continue
            request = item.get("request") or {}
            method = str(request.get("method", "GET")).upper()
            if method not in SAFE_METHODS:
                continue
            url = request.get("url")
            if isinstance(url, dict):
                url = url.get("raw") or ""
            url = substitute(str(url or ""))
            if not url.startswith(("http://", "https://")):
                continue
            headers = {
                str(h.get("key")): substitute(str(h.get("value", "")))
                for h in (request.get("header") or [])
                if isinstance(h, dict) and h.get("key")
            }
            specs.append(RequestSpec(url=url, method=method, headers=headers, name=str(item.get("name", ""))))

    walk(data.get("item"))
    return specs


@dataclass
class OpenApiEndpoint:
    url: str
    method: str
    operation_id: str = ""
    tags: List[str] = field(default_factory=list)
    secured: bool = False

    @property
    def looks_sensitive(self) -> bool:
        text = f"{self.url} {self.operation_id} {' '.join(self.tags)}".lower()
        return self.secured or any(k in text for k in ("account", "user", "profile", "auth", "token", "billing", "payment", "order", "me"))


def openapi_endpoints(path: str, base_url: Optional[str] = None) -> List[OpenApiEndpoint]:
    """Load an OpenAPI/Swagger document and return its GET/HEAD endpoints."""
    data = load_structured(path)
    if not isinstance(data, dict) or "paths" not in data:
        raise InputError(f"{path} does not look like an OpenAPI document (missing 'paths').")
    if base_url is None:
        servers = data.get("servers") or []
        base_url = str(servers[0].get("url")) if servers and isinstance(servers[0], dict) else ""
        if base_url and "://" not in base_url:
            base_url = "https://localhost" + (base_url if base_url.startswith("/") else "/" + base_url)
    base_url = (base_url or "").rstrip("/")
    global_security = data.get("security")

    endpoints: List[OpenApiEndpoint] = []
    for route, operations in (data.get("paths") or {}).items():
        if not isinstance(operations, dict):
            continue
        for method, operation in operations.items():
            if method.lower() not in {"get", "head"} or not isinstance(operation, dict):
                continue
            secured = bool(operation.get("security", global_security))
            url = base_url + route if base_url else route
            endpoints.append(
                OpenApiEndpoint(
                    url=url,
                    method=method.upper(),
                    operation_id=str(operation.get("operationId", "")),
                    tags=[str(t) for t in (operation.get("tags") or [])],
                    secured=secured,
                )
            )
    return endpoints


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------

def read_urls_from_stream(stream=None) -> List[str]:
    """Read one URL per line from a stream (defaults to stdin)."""
    stream = stream or sys.stdin
    return [line.strip() for line in stream if line.strip() and not line.strip().startswith("#")]


def load_responses_from_directory(directory: str) -> List[HttpResponse]:
    """Load every ``*.json`` / ``*.txt`` response fixture in a directory."""
    from cache_analyzer.parser import parse_json_response_file, parse_raw_response_file

    if not os.path.isdir(directory):
        raise InputError(f"Not a directory: {directory}")
    responses: List[HttpResponse] = []
    for name in sorted(os.listdir(directory)):
        full = os.path.join(directory, name)
        if not os.path.isfile(full):
            continue
        try:
            if name.endswith(".json"):
                responses.append(parse_json_response_file(full))
            elif name.endswith((".txt", ".http", ".raw")):
                responses.append(parse_raw_response_file(full))
        except ValidationError as exc:
            raise InputError(f"{name}: {exc}") from exc
    return responses
