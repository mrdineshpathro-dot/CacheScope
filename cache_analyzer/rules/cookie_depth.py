"""
Rule module: cookie depth (CCA-130 .. CCA-139).

Extends the cookie analysis to cache hits, cookie scope, SameSite,
lifetimes, deletion cookies and token-shaped cookie values.
"""
from __future__ import annotations

import re

from cache_analyzer.models import Confidence, Severity
from cache_analyzer.rules.base import CWE524, CWE525, OWASP_WSTG_CACHE, RFC9111, cc_evidence, rule
from cache_analyzer.utils.net import host_of

_JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.")
_LONG_TOKEN_RE = re.compile(r"^[A-Za-z0-9\-._~+/]{40,}={0,2}$")


@rule(
    "CCA-130",
    "Set-Cookie on a response served from a shared cache",
    "cookie_depth",
    Severity.HIGH,
    description="A response that edge headers report as served from a cache also sets a cookie.",
    why="The cached entry carries a Set-Cookie header; depending on the cache, the cookie can be replayed to other clients.",
    rec="Never cache responses that set cookies: use 'Cache-Control: private, no-store'.",
    headers=["Set-Cookie", "Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111],
    tags=["cookies", "evidence", "shared-cache"],
    suggested="Cache-Control: private, no-store",
    confidence=Confidence.HIGH,
)
def cookie_on_hit(ctx):
    if ctx.response.has_set_cookie() and ctx.evidence.is_hit:
        return {"evidence": [f"Set-Cookie: {c.name}" for c in ctx.response.cookies] + ctx.evidence.details}
    return None


@rule(
    "CCA-131",
    "Cookie scoped to a parent domain on a cacheable response",
    "cookie_depth",
    Severity.LOW,
    description="A cookie is scoped to a parent domain rather than the exact host, on a response that can be cached.",
    why="Parent-domain cookies are sent to every subdomain, so a cached response on one host can affect sessions on another.",
    rec="Scope cookies to the exact host where possible (omit Domain) and avoid caching responses that set them.",
    headers=["Set-Cookie"],
    cwe=[CWE525],
    refs=[OWASP_WSTG_CACHE],
    tags=["cookies", "scope"],
)
def cookie_parent_domain(ctx):
    host = host_of(ctx.response.final_url or ctx.response.url).lower()
    out = []
    for cookie in ctx.response.cookies:
        domain = (cookie.domain or "").lstrip(".").lower()
        if domain and host and host != domain and host.endswith("." + domain):
            out.append({"evidence": [f"Cookie '{cookie.name}' Domain={cookie.domain}", f"Host: {host}"]})
    return out or None


@rule(
    "CCA-132",
    "'SameSite=None' cookie without Secure on a cacheable response",
    "cookie_depth",
    Severity.LOW,
    description="A cookie declares SameSite=None but not Secure, on a response that can be cached.",
    why="Browsers reject the cookie; combined with caching, the intent (cross-site delivery) is rarely met.",
    rec="Add Secure (and reconsider SameSite=None) and avoid caching the response.",
    headers=["Set-Cookie"],
    refs=[OWASP_WSTG_CACHE],
    tags=["cookies"],
    confidence=Confidence.HIGH,
)
def samesite_none_insecure(ctx):
    out = []
    for cookie in ctx.response.cookies:
        if (cookie.same_site or "").lower() == "none" and not cookie.secure:
            out.append({"evidence": [f"Cookie '{cookie.name}': SameSite=None, Secure missing"]})
    return out or None


@rule(
    "CCA-133",
    "Session cookie outlives the cache entry on a shared-cacheable response",
    "cookie_depth",
    Severity.LOW,
    description="A session-like cookie has a longer lifetime than the shared cache lifetime of the response that set it.",
    why="The cached copy can be replayed while the cookie is still valid, extending the exposure window.",
    rec="Do not share-cache responses that set session cookies; keep both lifetimes short.",
    headers=["Set-Cookie", "Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111],
    tags=["cookies", "freshness"],
)
def cookie_outlives_cache(ctx):
    if not ctx.policy.shared_cache_permitted:
        return None
    lifetime = ctx.policy.freshness.lifetime
    if lifetime is None:
        return None
    out = []
    for cookie in ctx.response.cookies:
        if cookie.looks_session_related() and cookie.max_age is not None and cookie.max_age > lifetime and cookie.max_age > 300:
            out.append({"evidence": [f"Cookie '{cookie.name}' Max-Age={cookie.max_age}s", f"Cache lifetime: {lifetime}s"]})
    return out or None


@rule(
    "CCA-134",
    "Set-Cookie on a 304 Not Modified response",
    "cookie_depth",
    Severity.MEDIUM,
    description="The conditional-request probe received a 304 that sets a cookie.",
    why="304 responses update stored headers; a cookie set on a 304 can be stored with the cached entry and replayed.",
    rec="Do not set cookies on 304 responses; mark the resource no-store if it is user-specific.",
    headers=["Set-Cookie"],
    cwe=[CWE524],
    refs=[RFC9111],
    tags=["cookies", "conditional"],
    probe="conditional",
    confidence=Confidence.HIGH,
)
def cookie_on_304(ctx):
    response = ctx.probe_response("conditional", 1)
    if response is not None and response.status_code == 304 and response.has_set_cookie():
        return {"evidence": [f"304 Set-Cookie: {c.name}" for c in response.cookies]}
    return None


@rule(
    "CCA-135",
    "Non-session cookies on a shared-cacheable, potentially sensitive response",
    "cookie_depth",
    Severity.INFO,
    description="Tracking or preference cookies are set on a shared-cacheable response with sensitivity indicators.",
    why="Any cookie on a shared-cacheable response is a signal that the response may be personalized.",
    rec="Confirm the response is not personalized; otherwise restrict caching.",
    headers=["Set-Cookie", "Cache-Control"],
    refs=[RFC9111],
    tags=["cookies", "awareness"],
    confidence=Confidence.LOW,
)
def non_session_cookies(ctx):
    cookies = [c for c in ctx.response.cookies if not c.looks_session_related()]
    if cookies and ctx.policy.shared_cache_permitted and ctx.is_any_sensitive:
        return {"evidence": [f"Set-Cookie: {c.name}" for c in cookies] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-136",
    "Cookie with path '/' on a potentially sensitive endpoint",
    "cookie_depth",
    Severity.INFO,
    description="A cookie set on a sensitive endpoint is scoped to the whole site.",
    why="Site-wide cookies are sent to every path, including static and public routes that may be cached.",
    rec="Scope cookies to the paths that need them.",
    headers=["Set-Cookie"],
    refs=[OWASP_WSTG_CACHE],
    tags=["cookies", "scope"],
    confidence=Confidence.LOW,
)
def cookie_root_path(ctx):
    if not ctx.is_any_sensitive:
        return None
    cookies = [c for c in ctx.response.cookies if (c.path or "/") == "/"]
    if cookies:
        return {"evidence": [f"Cookie '{cookie.name}' Path=/" for cookie in cookies]}
    return None


@rule(
    "CCA-137",
    "Token-shaped cookie value on a cacheable response",
    "cookie_depth",
    Severity.LOW,
    description="A cookie value looks like a JWT or a long bearer token, and the response can be cached.",
    why="If the response is cached, the token-shaped value may be stored with it and replayed.",
    rec="Mark the response 'no-store' and keep tokens out of cacheable responses.",
    headers=["Set-Cookie", "Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111],
    tags=["cookies", "tokens"],
    confidence=Confidence.MEDIUM,
)
def token_cookie(ctx):
    if ctx.policy.is_no_store:
        return None
    out = []
    for cookie in ctx.response.cookies:
        raw = cookie.raw or ""
        value = raw.split(";", 1)[0].partition("=")[2].strip().strip('"')
        if _JWT_RE.match(value) or _LONG_TOKEN_RE.match(value):
            out.append({"evidence": [f"Cookie '{cookie.name}' has a token-shaped value (redacted)"]})
    return out or None


@rule(
    "CCA-138",
    "Set-Cookie on a response marked 'public'",
    "cookie_depth",
    Severity.MEDIUM,
    description="The response sets a cookie and is explicitly marked public, inviting shared caches to store it.",
    why="A stored Set-Cookie header can be replayed to other users of the same shared cache.",
    rec="Remove 'public' from responses that set cookies, or stop setting cookies on them.",
    headers=["Set-Cookie", "Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111],
    tags=["cookies", "shared-cache"],
    suggested="Cache-Control: private, no-store",
    confidence=Confidence.HIGH,
)
def cookie_on_public(ctx):
    if ctx.response.has_set_cookie() and ctx.policy.is_public:
        return {"evidence": [f"Set-Cookie: {c.name}" for c in ctx.response.cookies] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-139",
    "Cookie deletion on a cacheable response",
    "cookie_depth",
    Severity.LOW,
    description="The response deletes a cookie (Max-Age=0 or past Expires) but can itself be cached.",
    why="A cached deletion response may not reach every client, so the cookie can remain set.",
    rec="Mark logout and deletion responses 'Cache-Control: no-store'.",
    headers=["Set-Cookie", "Cache-Control"],
    refs=[RFC9111, OWASP_WSTG_CACHE],
    tags=["cookies", "logout"],
    suggested="Cache-Control: no-store",
)
def deletion_cookie_cacheable(ctx):
    if ctx.policy.is_no_store:
        return None
    deletions = [cookie for cookie in ctx.response.cookies if cookie.is_deletion]
    if deletions:
        return {"evidence": [f"Cookie '{cookie.name}' is being deleted" for cookie in deletions] + cc_evidence(ctx)}
    return None
