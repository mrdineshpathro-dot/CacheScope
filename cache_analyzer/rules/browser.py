"""
Rule module: browser-side caching, service workers and PWA (CCA-120 .. CCA-129).

Browsers add caches the server does not control: the HTTP disk cache,
the back/forward cache, and service-worker caches.
"""
from __future__ import annotations

import re

from cache_analyzer.models import Confidence, Severity
from cache_analyzer.rules.base import CWE525, MDN_CC, OWASP_WSTG_CACHE, RFC9111, cc_evidence, rule

_SW_PATHS = ("/sw.js", "/service-worker.js", "/serviceworker.js", "/sw.min.js", "/service-worker.min.js")
_MANIFEST_SUFFIXES = ("manifest.json", ".webmanifest", "manifest.webmanifest")
_LOGOUT_RE = re.compile(r"/(log|sign)-?out(/|$|\?)", re.I)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_STATIC_SUFFIXES = (
    ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif", ".ico",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm", ".mp3",
)
_SERVICE_WORKER_NAMES = ("/sw.js", "/service-worker.js", "/serviceworker.js")


def _path(ctx) -> str:
    url = ctx.response.final_url or ctx.response.url
    return url.split("?", 1)[0].lower()


@rule(
    "CCA-120",
    "Service worker script is cacheable",
    "browser",
    Severity.MEDIUM,
    description=(
        "A service-worker script is served with a positive caching lifetime. Browsers keep the "
        "worker until its script changes, so a cached worker can outlive a security fix."
    ),
    why="A stale service worker intercepts every request from the origin and can serve outdated or vulnerable logic.",
    rec="Serve service workers with 'Cache-Control: no-cache' (or a very short max-age).",
    headers=["Cache-Control"],
    refs=[MDN_CC],
    tags=["service-worker", "browser-cache"],
    suggested="Cache-Control: no-cache",
    confidence=Confidence.HIGH,
)
def service_worker_cacheable(ctx):
    path = _path(ctx)
    is_sw = path.endswith(_SW_PATHS) or ctx.header("service-worker-allowed") is not None
    if not is_sw:
        return None
    max_age = ctx.policy.max_age_seconds()
    if ctx.policy.is_no_store or (max_age is not None and max_age == 0):
        return None
    if max_age is None and not ctx.policy.is_public and not ctx.policy.expires:
        return None
    return {"evidence": [f"Path: {path}", f"Service-Worker-Allowed: {ctx.header('service-worker-allowed') or '(missing)'}"] + cc_evidence(ctx)}


@rule(
    "CCA-121",
    "Web app manifest has a long cache lifetime",
    "browser",
    Severity.LOW,
    description="A web app manifest is cached for more than a day, so start URL, scope and icons can become stale.",
    why="Stale manifests can point installed apps at outdated or withdrawn URLs.",
    rec="Use a short lifetime (minutes to hours) for manifests.",
    headers=["Cache-Control"],
    refs=[MDN_CC],
    tags=["pwa", "browser-cache"],
)
def manifest_long_lived(ctx):
    path = _path(ctx)
    max_age = ctx.policy.max_age_seconds()
    if path.endswith(_MANIFEST_SUFFIXES) and max_age is not None and max_age > 86400:
        return {"evidence": [f"Path: {path}"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-122",
    "Logout endpoint is cacheable",
    "browser",
    Severity.LOW,
    description="A logout endpoint can be cached and does not send Clear-Site-Data.",
    why="A cached logout response can be replayed, and browser caches may keep authenticated pages reachable via history.",
    rec="Serve logout with 'Cache-Control: no-store' and 'Clear-Site-Data: \"cache\", \"cookies\", \"storage\"'.",
    headers=["Cache-Control", "Clear-Site-Data"],
    cwe=[CWE525],
    refs=[OWASP_WSTG_CACHE],
    tags=["logout", "browser-cache"],
    suggested="Cache-Control: no-store",
)
def logout_cacheable(ctx):
    if _LOGOUT_RE.search(_path(ctx)) and not ctx.policy.is_no_store and not ctx.header("clear-site-data"):
        return {"evidence": [f"Path: {_path(ctx)}", "Clear-Site-Data: (missing)"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-123",
    "Highly sensitive response may persist in the back/forward cache",
    "browser",
    Severity.INFO,
    description=(
        "A response with strong sensitivity indicators is not marked no-store, so browsers may keep "
        "the page in the back/forward cache and restore it after logout."
    ),
    why="bfcache restores a full page snapshot, including form state, without contacting the server.",
    rec="Use 'Cache-Control: no-store' on highly sensitive pages (authentication, payment, personal data).",
    headers=["Cache-Control"],
    cwe=[CWE525],
    refs=[OWASP_WSTG_CACHE],
    tags=["bfcache", "browser-cache"],
    suggested="Cache-Control: no-store",
    confidence=Confidence.LOW,
)
def bfcache_exposure(ctx):
    if ctx.is_highly_sensitive and not ctx.policy.is_no_store:
        return {"evidence": cc_evidence(ctx)}
    return None


@rule(
    "CCA-124",
    "'no-store' on a static asset disables useful caching",
    "browser",
    Severity.INFO,
    description="A static asset is served with no-store, so browsers re-download it on every navigation.",
    why="Not a security issue; flagged because it is usually unintentional and hurts performance.",
    rec="For fingerprinted assets use 'Cache-Control: public, max-age=31536000, immutable'.",
    headers=["Cache-Control"],
    refs=[MDN_CC],
    tags=["performance", "awareness"],
    confidence=Confidence.LOW,
)
def no_store_static(ctx):
    path = _path(ctx)
    if path.endswith(_SERVICE_WORKER_NAMES):
        return None  # no-store on a service worker script is a deliberate choice
    if ctx.policy.is_no_store and path.endswith(_STATIC_SUFFIXES):
        return {"evidence": [f"Path: {path}"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-125",
    "ETag appears to contain user-identifying data",
    "browser",
    Severity.LOW,
    description="The ETag value looks like an email address or another identifier, which may leak through conditional requests and logs.",
    why="ETags are echoed in If-None-Match headers and often logged; identifiers in them can be correlated across requests.",
    rec="Use opaque, non-identifying ETag values (hashes).",
    headers=["ETag"],
    cwe=[CWE525],
    refs=[RFC9111],
    tags=["validators", "privacy"],
    confidence=Confidence.MEDIUM,
)
def etag_identifying(ctx):
    etag = ctx.policy.etag
    if etag and _EMAIL_RE.search(etag):
        return {"evidence": [f"ETag: {etag[:80]}"]}
    return None


@rule(
    "CCA-126",
    "HTML document cached without a validator",
    "browser",
    Severity.INFO,
    description="An HTML document has a positive max-age but no ETag or Last-Modified, so it cannot be revalidated.",
    why="Browsers must refetch the full document once it expires; validators enable cheap 304 revalidation.",
    rec="Emit an ETag (or Last-Modified) for HTML documents, or use 'no-cache' so the browser revalidates.",
    headers=["Cache-Control", "ETag", "Last-Modified"],
    refs=[RFC9111],
    tags=["validators", "browser-cache"],
    confidence=Confidence.LOW,
)
def html_no_validator(ctx):
    ct = (ctx.response.content_type or "").lower()
    max_age = ctx.policy.max_age_seconds()
    if "html" in ct and max_age is not None and max_age > 0 and not ctx.policy.etag and not ctx.policy.last_modified:
        return {"evidence": [f"Content-Type: {ctx.response.content_type}", "ETag/Last-Modified: (missing)"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-127",
    "'no-cache' where 'no-store' may be intended",
    "browser",
    Severity.LOW,
    description=(
        "A response with strong sensitivity indicators uses 'no-cache'. The response is still stored "
        "by caches and only revalidated before reuse."
    ),
    why="no-cache permits storage; for authentication and payment data, no-store is usually the intended control.",
    rec="Use 'Cache-Control: no-store' for highly sensitive responses.",
    headers=["Cache-Control"],
    cwe=[CWE525],
    refs=[MDN_CC, OWASP_WSTG_CACHE],
    tags=["directives", "sensitive"],
    suggested="Cache-Control: no-store",
)
def no_cache_vs_no_store(ctx):
    if ctx.is_highly_sensitive and ctx.policy.is_no_cache and not ctx.policy.is_no_store:
        return {"evidence": cc_evidence(ctx)}
    return None


@rule(
    "CCA-128",
    "Broad Service-Worker-Allowed scope",
    "browser",
    Severity.LOW,
    description="Service-Worker-Allowed grants a scope broader than the script path, potentially covering sensitive routes.",
    why="A worker with a broad scope intercepts requests for endpoints the developer did not intend.",
    rec="Restrict Service-Worker-Allowed to the minimal scope required.",
    headers=["Service-Worker-Allowed"],
    refs=[MDN_CC],
    tags=["service-worker"],
)
def broad_sw_scope(ctx):
    value = ctx.header("service-worker-allowed")
    if value and value.strip() == "/" and ctx.is_any_sensitive:
        return {"evidence": [f"Service-Worker-Allowed: {value}"]}
    return None


@rule(
    "CCA-129",
    "Potentially sensitive response is stored in the browser cache",
    "browser",
    Severity.LOW,
    description="A response with sensitivity indicators uses 'private' with a positive lifetime, so it is written to the browser's disk cache.",
    why="Browser caches persist across sessions and are accessible to anyone with access to the device or profile.",
    rec="For highly sensitive content use 'no-store'; otherwise keep the private lifetime short.",
    headers=["Cache-Control"],
    cwe=[CWE525],
    refs=[OWASP_WSTG_CACHE, MDN_CC],
    tags=["browser-cache", "sensitive"],
    suggested="Cache-Control: no-store",
)
def browser_disk_cache(ctx):
    policy = ctx.policy
    max_age = policy.max_age_seconds()
    if ctx.is_any_sensitive and policy.is_private and max_age is not None and max_age > 0 and not policy.is_no_store:
        return {"evidence": cc_evidence(ctx) + [f"Browser cache lifetime: {max_age}s"]}
    return None
