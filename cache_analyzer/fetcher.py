"""
Safe HTTP fetching for Cache-Control Analyzer.

This module performs read-only `GET`/`HEAD` requests against
explicitly supplied, user-authorized URLs. It never submits forms,
never retries destructive methods, and never attempts cache
manipulation or exploitation of any kind.

Every hop (initial URL and each redirect) is validated against the
active :class:`~cache_analyzer.scope.Scope` and counted against the
request budget.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import httpx

from cache_analyzer.config import AppConfig
from cache_analyzer.logger import get_logger
from cache_analyzer.models import HttpRequest, HttpResponse, RedirectHop
from cache_analyzer.scope import RequestBudget, Scope
from cache_analyzer.utils.http import guess_content_length, guess_content_type, parse_all_cookies
from cache_analyzer.utils.net import host_of
from cache_analyzer.utils.validators import ValidationError, validate_method, validate_url

logger = get_logger()


class FetchError(RuntimeError):
    """Raised when a URL cannot be fetched safely."""


class CookieJar:
    """Minimal host-scoped cookie jar (best-effort; no path/expiry handling)."""

    def __init__(self, initial: Optional[Dict[str, Dict[str, str]]] = None):
        self._cookies: Dict[str, Dict[str, str]] = initial or {}
        self._lock = threading.Lock()

    @classmethod
    def load(cls, path: str) -> CookieJar:
        if not os.path.isfile(path):
            return cls()
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError) as exc:
            raise ValidationError(f"Cannot read cookie jar {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise ValidationError(f"Cookie jar {path} must contain a JSON object.")
        return cls({str(host): {str(k): str(v) for k, v in cookies.items()} for host, cookies in data.items()})

    def save(self, path: str) -> None:
        directory = os.path.dirname(os.path.abspath(path))
        if directory:
            os.makedirs(directory, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self._cookies, fh, indent=2, sort_keys=True)

    def header_for(self, host: str) -> Optional[str]:
        with self._lock:
            cookies = self._cookies.get(host) or self._cookies.get("*") or {}
            if not cookies:
                return None
            return "; ".join(f"{name}={value}" for name, value in cookies.items())

    def update(self, host: str, cookies) -> None:
        with self._lock:
            bucket = self._cookies.setdefault(host, {})
            for cookie in cookies:
                if cookie.is_deletion:
                    bucket.pop(cookie.name, None)
                else:
                    bucket[cookie.name] = cookie.raw.split(";", 1)[0].partition("=")[2]

    def update_from_headers(self, host: str, headers: Dict[str, str]) -> None:
        self.update(host, parse_all_cookies(headers))

    def as_dict(self) -> Dict[str, Dict[str, str]]:
        with self._lock:
            return {host: dict(cookies) for host, cookies in self._cookies.items()}


@dataclass
class FetchOptions:
    timeout_seconds: float = 10.0
    user_agent: str = "CacheControlAnalyzer/2.0"
    follow_redirects: bool = True
    max_redirects: int = 5
    insecure: bool = False
    method: str = "GET"
    no_body: bool = True
    max_body_bytes: int = 262_144
    retries: int = 2
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    cookie_jar: Optional[CookieJar] = None
    proxy: Optional[str] = None
    scope: Optional[Scope] = None
    budget: Optional[RequestBudget] = None
    vantage: Optional[str] = None


def _method_is_safe(method: str) -> str:
    try:
        return validate_method(method)
    except ValidationError as exc:
        raise ValidationError(str(exc)) from exc


def build_request_headers(options: FetchOptions, url: str) -> Dict[str, str]:
    """Compose the outgoing headers for ``url``."""
    headers: Dict[str, str] = {"User-Agent": options.user_agent}
    headers.update(options.headers)
    cookie_pairs: List[str] = []
    if options.cookies:
        cookie_pairs.append("; ".join(f"{name}={value}" for name, value in options.cookies.items()))
    if options.cookie_jar is not None:
        jar_header = options.cookie_jar.header_for(host_of(url))
        if jar_header:
            cookie_pairs.append(jar_header)
    if cookie_pairs and not any(name.lower() == "cookie" for name in headers):
        headers["Cookie"] = "; ".join(cookie_pairs)
    return headers


def build_http_response(
    *,
    url: str,
    final_url: str,
    status_code: int,
    http_version: Optional[str],
    reason: Optional[str],
    headers: Dict[str, str],
    content: bytes,
    encoding: Optional[str],
    options: FetchOptions,
    elapsed: float,
    redirect_chain: List[RedirectHop],
    tls_version: Optional[str] = None,
    tls_cipher: Optional[str] = None,
    warnings: Optional[List[str]] = None,
) -> HttpResponse:
    """Normalize a raw HTTP response into the typed model."""
    body_text: Optional[str] = None
    truncated = False
    body_sha256: Optional[str] = None
    body_length: Optional[int] = None
    if not options.no_body and options.method == "GET":
        raw = content
        body_length = len(raw)
        body_sha256 = hashlib.sha256(raw).hexdigest()
        if len(raw) > options.max_body_bytes:
            raw = raw[: options.max_body_bytes]
            truncated = True
        body_text = raw.decode(encoding or "utf-8", errors="replace")

    cookies = parse_all_cookies(headers)
    if options.cookie_jar is not None:
        options.cookie_jar.update(host_of(final_url), cookies)

    request = HttpRequest(
        method=options.method,
        url=url,
        headers=build_request_headers(options, url),
        cookies=dict(options.cookies),
    )

    return HttpResponse(
        url=url,
        final_url=final_url,
        status_code=status_code,
        http_version=http_version,
        reason=reason,
        headers=headers,
        body=body_text,
        body_truncated=truncated,
        body_sha256=body_sha256,
        body_length=body_length,
        content_type=guess_content_type(headers),
        content_length=guess_content_length(headers, body_text),
        server=headers.get("Server") or headers.get("server"),
        response_time_seconds=round(elapsed, 4),
        redirect_chain=redirect_chain,
        tls_version=tls_version,
        tls_cipher=tls_cipher,
        cookies=cookies,
        source="url",
        request=request,
        vantage=options.vantage,
        warnings=list(warnings or []),
    )


def _tls_info(response: httpx.Response) -> Tuple[Optional[str], Optional[str]]:
    tls_version = None
    tls_cipher = None
    try:
        network_stream = response.extensions.get("network_stream")
        if network_stream is not None:
            ssl_obj = network_stream.get_extra_info("ssl_object")
            if ssl_obj is not None:
                tls_version = ssl_obj.version()
                cipher = ssl_obj.cipher()
                if cipher:
                    tls_cipher = cipher[0]
    except Exception:  # pragma: no cover - best-effort only
        pass
    return tls_version, tls_cipher


def fetch_url(url: str, options: Optional[FetchOptions] = None) -> HttpResponse:
    """Fetch a single URL and return a normalized HttpResponse.

    Safety properties:
      * Only GET/HEAD are allowed.
      * TLS certificates are verified by default (``--insecure`` opts out,
        intended for lab/testing environments only).
      * Redirects are capped by ``max_redirects`` and the full chain is
        recorded; every hop is re-checked against the scope.
      * Response bodies are capped at ``max_body_bytes`` to avoid
        unbounded memory consumption; bodies are skipped entirely when
        ``no_body`` is set (the default), since only metadata is needed
        for most caching analysis.
    """
    options = options or FetchOptions()
    url = validate_url(url)
    method = _method_is_safe(options.method)
    options.method = method
    scope = options.scope or Scope()

    redirect_chain: List[RedirectHop] = []
    warnings: List[str] = []
    last_exc: Optional[Exception] = None
    attempts = max(1, options.retries + 1)

    for attempt in range(attempts):
        try:
            start = time.monotonic()
            client_kwargs = {
                "verify": not options.insecure,
                "follow_redirects": False,
                "timeout": options.timeout_seconds,
            }
            if options.proxy:
                client_kwargs["proxy"] = options.proxy
            with httpx.Client(**client_kwargs) as client:
                current_url = url
                response = None
                for _ in range(options.max_redirects + 1):
                    warning = scope.check(current_url, budget=options.budget, context="request")
                    if warning:
                        warnings.append(warning)
                    headers = build_request_headers(options, current_url)
                    response = client.request(method, current_url, headers=headers)
                    if response.is_redirect and options.follow_redirects:
                        redirect_chain.append(
                            RedirectHop(
                                url=str(response.url),
                                status_code=response.status_code,
                                headers={k: v for k, v in response.headers.items()},
                            )
                        )
                        next_url = response.headers.get("location")
                        if not next_url:
                            break
                        current_url = str(httpx.URL(current_url).join(next_url))
                        continue
                    break
                elapsed = time.monotonic() - start

            if response is None:
                raise FetchError("No response received.")

            headers_dict = {k: v for k, v in response.headers.items()}
            tls_version, tls_cipher = _tls_info(response)

            return build_http_response(
                url=url,
                final_url=str(response.url),
                status_code=response.status_code,
                http_version=response.http_version,
                reason=response.reason_phrase,
                headers=headers_dict,
                content=response.content,
                encoding=response.encoding,
                options=options,
                elapsed=elapsed,
                redirect_chain=redirect_chain,
                tls_version=tls_version,
                tls_cipher=tls_cipher,
                warnings=warnings,
            )
        except (httpx.TimeoutException, httpx.RequestError) as exc:
            last_exc = exc
            logger.warning("Fetch error for %s: %s (attempt %d/%d)", url, exc, attempt + 1, attempts)
            if attempt + 1 < attempts:
                time.sleep(min(2 ** attempt * 0.25, 2.0))
        except ValidationError:
            raise
        except Exception as exc:  # noqa: BLE001 - normalize unexpected client errors
            last_exc = exc
            logger.warning("Unexpected fetch error for %s: %s", url, exc)
            break

    raise FetchError(f"Failed to fetch {url}: {last_exc}") from last_exc


def options_from_config(
    config: AppConfig,
    method: Optional[str] = None,
    *,
    scope: Optional[Scope] = None,
    budget: Optional[RequestBudget] = None,
    cookie_jar: Optional[CookieJar] = None,
    headers: Optional[Dict[str, str]] = None,
    cookies: Optional[Dict[str, str]] = None,
    proxy: Optional[str] = None,
    vantage: Optional[str] = None,
) -> FetchOptions:
    merged_headers = dict(config.request_headers)
    merged_headers.update(headers or {})
    merged_cookies = dict(config.cookies)
    merged_cookies.update(cookies or {})
    return FetchOptions(
        timeout_seconds=config.timeout_seconds,
        user_agent=config.user_agent,
        follow_redirects=config.follow_redirects,
        max_redirects=config.max_redirects,
        insecure=config.insecure,
        method=(method or config.method or "GET").upper(),
        no_body=config.no_body,
        max_body_bytes=config.max_body_bytes,
        retries=config.retries,
        headers=merged_headers,
        cookies=merged_cookies,
        cookie_jar=cookie_jar,
        proxy=proxy or config.proxy,
        scope=scope or Scope.from_config(config),
        budget=budget,
        vantage=vantage,
    )


def fetch_from_config(
    url: str,
    config: AppConfig,
    method: Optional[str] = None,
    **kwargs,
) -> HttpResponse:
    return fetch_url(url, options_from_config(config, method, **kwargs))
