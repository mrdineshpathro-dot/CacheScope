"""
Target discovery: sitemaps, robots.txt, a scoped crawler, and a
sensitive-endpoint wordlist.

Discovery only produces URL lists; analysis is a separate step. The
crawler is same-origin by default, depth- and page-limited, rate
limited, and every request passes through the active scope.
"""
from __future__ import annotations

import re
import time
from typing import Callable, Dict, List, Optional, Set
from urllib.parse import urldefrag, urljoin, urlsplit

from cache_analyzer.config import AppConfig
from cache_analyzer.fetcher import FetchError, fetch_url, options_from_config
from cache_analyzer.logger import get_logger
from cache_analyzer.scope import RequestBudget, Scope
from cache_analyzer.utils.net import same_origin
from cache_analyzer.utils.validators import ValidationError

logger = get_logger()

_LINK_RE = re.compile(r"""<a\s[^>]*href\s*=\s*["']([^"'#][^"']*)["']""", re.I | re.S)
_SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
_SKIP_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css", ".woff", ".woff2",
    ".ttf", ".eot", ".mp4", ".webm", ".mp3", ".zip", ".gz", ".tar", ".pdf", ".dmg", ".exe",
)

SENSITIVE_WORDLIST = [
    "/account", "/account/settings", "/profile", "/dashboard", "/settings", "/api/me",
    "/api/user", "/api/users/me", "/api/profile", "/api/account", "/api/session",
    "/api/v1/me", "/api/v1/user", "/api/v2/me", "/me", "/user", "/users/me",
    "/billing", "/billing/invoices", "/invoices", "/orders", "/checkout", "/payment",
    "/wallet", "/statements", "/admin", "/admin/login", "/login", "/logout", "/signin",
    "/signup", "/register", "/password-reset", "/reset-password", "/forgot-password",
    "/otp", "/mfa", "/2fa", "/auth", "/auth/callback", "/oauth/callback", "/sso",
    "/token", "/tokens", "/api/keys", "/api/tokens", "/graphql", "/api/graphql",
    "/health", "/status", "/metrics", "/debug", "/actuator", "/actuator/env",
    "/.well-known/security.txt", "/manifest.json", "/sw.js", "/service-worker.js",
    "/robots.txt", "/sitemap.xml",
]


def _fetch_text(url: str, config: AppConfig, scope: Scope, budget: Optional[RequestBudget]):
    options = options_from_config(config, scope=scope, budget=budget)
    options.no_body = False
    options.max_body_bytes = min(options.max_body_bytes or 262_144, 1_048_576)
    return fetch_url(url, options)


def parse_sitemap(xml_text: str, base_url: str = "") -> List[str]:
    """Return the ``<loc>`` URLs from a sitemap or sitemap index."""
    return [urljoin(base_url, loc.strip()) for loc in _SITEMAP_LOC_RE.findall(xml_text or "")]


def parse_robots(text: str, base_url: str = "") -> Dict[str, List[str]]:
    """Return sitemaps and disallowed paths declared in robots.txt."""
    sitemaps: List[str] = []
    disallow: List[str] = []
    for raw_line in (text or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if key == "sitemap" and value:
            sitemaps.append(urljoin(base_url, value))
        elif key == "disallow" and value:
            disallow.append(value)
    return {"sitemaps": sitemaps, "disallow": disallow}


def discover_from_sitemap(
    base_url: str,
    config: AppConfig,
    *,
    scope: Optional[Scope] = None,
    budget: Optional[RequestBudget] = None,
    max_urls: int = 500,
) -> List[str]:
    """Fetch ``/sitemap.xml`` (and nested sitemap indexes, one level) and return URLs."""
    scope = scope or Scope.from_config(config)
    root = base_url.rstrip("/") + "/sitemap.xml"
    try:
        response = _fetch_text(root, config, scope, budget)
    except (FetchError, ValidationError) as exc:
        logger.warning("Sitemap fetch failed for %s: %s", root, exc)
        return []
    if response.status_code != 200 or not response.body:
        return []
    urls = parse_sitemap(response.body, base_url)
    if urls and all(u.lower().endswith((".xml", ".xml.gz")) for u in urls[:5]):
        nested: List[str] = []
        for child in urls[:10]:
            try:
                child_response = _fetch_text(child, config, scope, budget)
            except (FetchError, ValidationError):
                continue
            if child_response.status_code == 200 and child_response.body:
                nested.extend(parse_sitemap(child_response.body, child))
        urls = nested or urls
    seen: Set[str] = set()
    out: List[str] = []
    for url in urls:
        if url in seen or not url.startswith(("http://", "https://")):
            continue
        seen.add(url)
        out.append(url)
        if len(out) >= max_urls:
            break
    return out


def _extract_links(body: str, base_url: str) -> List[str]:
    try:
        from bs4 import BeautifulSoup  # type: ignore

        soup = BeautifulSoup(body[:1_000_000], "html.parser")
        hrefs = [a.get("href") for a in soup.find_all("a", href=True)]
    except Exception:  # noqa: BLE001
        hrefs = _LINK_RE.findall(body[:1_000_000])
    links = []
    for href in hrefs:
        if not href or href.startswith(("mailto:", "javascript:", "tel:", "data:")):
            continue
        absolute, _frag = urldefrag(urljoin(base_url, href))
        if absolute.startswith(("http://", "https://")):
            links.append(absolute)
    return links


def crawl(
    start_url: str,
    config: AppConfig,
    *,
    max_pages: int = 50,
    max_depth: int = 2,
    same_origin_only: bool = True,
    include: Optional[str] = None,
    exclude: Optional[str] = None,
    scope: Optional[Scope] = None,
    budget: Optional[RequestBudget] = None,
    progress: Optional[Callable[[int, str], None]] = None,
) -> List[str]:
    """Breadth-first crawl from ``start_url`` and return the discovered URLs."""
    scope = scope or Scope.from_config(config)
    include_re = re.compile(include, re.I) if include else None
    exclude_re = re.compile(exclude, re.I) if exclude else None
    min_interval = 1.0 / max(config.rate_limit_per_sec, 0.1)

    queue: List[tuple] = [(start_url, 0)]
    visited: Set[str] = set()
    found: List[str] = []

    while queue and len(found) < max_pages:
        url, depth = queue.pop(0)
        if url in visited:
            continue
        visited.add(url)
        if include_re and not include_re.search(url):
            continue
        if exclude_re and exclude_re.search(url):
            continue
        if same_origin_only and not same_origin(start_url, url):
            continue
        try:
            scope.check(url, budget=budget, context="crawl")
            time.sleep(min_interval)
            response = _fetch_text(url, config, scope, budget)
        except (FetchError, ValidationError) as exc:
            logger.warning("Crawl skipped %s: %s", url, exc)
            continue
        found.append(url)
        if progress is not None:
            progress(len(found), url)
        if depth >= max_depth or not response.body:
            continue
        if "html" not in (response.content_type or "").lower():
            continue
        for link in _extract_links(response.body, response.final_url or url):
            if link in visited:
                continue
            path = urlsplit(link).path.lower()
            if path.endswith(_SKIP_EXTENSIONS):
                continue
            queue.append((link, depth + 1))
    return found


def wordlist_urls(base_url: str, paths: Optional[List[str]] = None) -> List[str]:
    """Build candidate URLs for the sensitive-endpoint wordlist."""
    base = base_url.rstrip("/")
    return [base + path for path in (paths or SENSITIVE_WORDLIST)]
