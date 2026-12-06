"""
Rule module: security headers x cache interaction (CCA-110 .. CCA-119).

Caching can defeat controls that are applied per-response: logout
directives, framing protections, referrer policy, and sensitive data in
URLs (which are the cache key and are logged everywhere).
"""
from __future__ import annotations

import re

from cache_analyzer.models import Confidence, Severity
from cache_analyzer.rules.base import CWE200, CWE524, CWE598, OWASP_WSTG_CACHE, RFC9111, cc_evidence, rule
from cache_analyzer.utils.redaction import sensitive_query_keys


def _cacheable(ctx) -> bool:
    policy = ctx.policy
    return not policy.is_no_store and (policy.shared_cache_permitted or (policy.max_age_seconds() or 0) > 0)


@rule(
    "CCA-110",
    "Clear-Site-Data on a cacheable response",
    "security_headers",
    Severity.MEDIUM,
    description=(
        "The response asks browsers to clear site data (typically a logout response) but is itself "
        "cacheable. A cached copy can be replayed after the user logs out."
    ),
    why="Logout responses are frequently cached by CDNs and browsers, so the session teardown can be undone or bypassed.",
    rec="Mark logout responses 'Cache-Control: no-store' and avoid caching any response that carries Clear-Site-Data.",
    headers=["Clear-Site-Data", "Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111, OWASP_WSTG_CACHE],
    tags=["logout", "browser-cache"],
    suggested="Cache-Control: no-store",
    confidence=Confidence.HIGH,
)
def clear_site_data_cacheable(ctx):
    if ctx.header("clear-site-data") and _cacheable(ctx):
        return {"evidence": [f"Clear-Site-Data: {ctx.header('clear-site-data')}"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-111",
    "Potentially sensitive cacheable HTML lacks framing protection",
    "security_headers",
    Severity.LOW,
    description=(
        "A cacheable HTML response with sensitivity indicators has neither X-Frame-Options nor a CSP "
        "frame-ancestors directive, so it can be framed by another site."
    ),
    why="Framing plus caching makes clickjacking and replay of cached sensitive pages easier.",
    rec="Add 'X-Frame-Options: DENY' or a CSP frame-ancestors directive, and restrict caching.",
    headers=["X-Frame-Options", "Content-Security-Policy"],
    refs=[OWASP_WSTG_CACHE],
    tags=["framing", "sensitive"],
    suggested="X-Frame-Options: DENY",
)
def missing_framing_protection(ctx):
    ct = (ctx.response.content_type or "").lower()
    if "html" not in ct or not ctx.is_any_sensitive or not _cacheable(ctx):
        return None
    xfo = ctx.header("x-frame-options")
    csp = (ctx.header("content-security-policy") or "").lower()
    if not xfo and "frame-ancestors" not in csp:
        return {"evidence": ["X-Frame-Options: (missing)", "Content-Security-Policy frame-ancestors: (missing)"]}
    return None


@rule(
    "CCA-112",
    "Sensitive query-string parameters on a cacheable URL",
    "security_headers",
    Severity.MEDIUM,
    description=(
        "The URL carries parameters that look like credentials or tokens and the response can be "
        "cached. URLs form the cache key and are recorded in browser history, proxy logs and referrers."
    ),
    why="A cached URL containing a token can be replayed or logged long after the token should have expired.",
    rec="Move sensitive values out of the URL (use headers or POST bodies) and mark the response 'no-store'.",
    headers=["Cache-Control"],
    cwe=[CWE598, CWE524],
    refs=[RFC9111],
    tags=["url", "sensitive"],
    suggested="Cache-Control: no-store",
    confidence=Confidence.HIGH,
)
def sensitive_query(ctx):
    keys = sorted(set(sensitive_query_keys(ctx.response.url) + sensitive_query_keys(ctx.response.final_url)))
    if keys and _cacheable(ctx):
        return {"evidence": ["Sensitive query parameter name(s): " + ", ".join(keys)] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-113",
    "Download response is shared-cacheable and potentially sensitive",
    "security_headers",
    Severity.LOW,
    description="A Content-Disposition: attachment response with sensitivity indicators may be stored by shared caches.",
    why="Downloads (statements, invoices, exports) are often user-specific and are frequently cached by CDNs.",
    rec="Use 'Cache-Control: private, no-store' for user-specific downloads.",
    headers=["Content-Disposition", "Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111],
    tags=["download", "shared-cache"],
)
def attachment_shared(ctx):
    disposition = (ctx.header("content-disposition") or "").lower()
    if "attachment" in disposition and ctx.policy.shared_cache_permitted and ctx.is_any_sensitive:
        return {"evidence": [f"Content-Disposition: {ctx.header('content-disposition')}"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-114",
    "Cacheable API response without 'X-Content-Type-Options: nosniff'",
    "security_headers",
    Severity.INFO,
    description="A cacheable JSON/API response does not send nosniff, so browsers may MIME-sniff a cached copy.",
    why="MIME sniffing of cached API responses can turn data into executable content.",
    rec="Send 'X-Content-Type-Options: nosniff' on all API responses.",
    headers=["X-Content-Type-Options"],
    refs=[RFC9111],
    tags=["api", "hygiene"],
    suggested="X-Content-Type-Options: nosniff",
    confidence=Confidence.LOW,
)
def missing_nosniff(ctx):
    ct = (ctx.response.content_type or "").lower()
    if ct.startswith(("application/json", "application/xml", "text/plain")) and _cacheable(ctx) and not ctx.header("x-content-type-options"):
        return {"evidence": [f"Content-Type: {ctx.response.content_type}", "X-Content-Type-Options: (missing)"]}
    return None


@rule(
    "CCA-115",
    "Cacheable redirect to a URL with sensitive query parameters",
    "security_headers",
    Severity.MEDIUM,
    description="The Location header of a cacheable redirect contains parameters that look like credentials or tokens.",
    why="Cached redirects replay the sensitive target URL to every client that hits the cache entry.",
    rec="Do not cache redirects that carry tokens; use 'Cache-Control: no-store'.",
    headers=["Location", "Cache-Control"],
    cwe=[CWE598, CWE524],
    refs=[RFC9111],
    tags=["redirect", "url", "sensitive"],
    suggested="Cache-Control: no-store",
)
def redirect_sensitive_location(ctx):
    location = ctx.header("location")
    if not location or not _cacheable(ctx):
        return None
    keys = sensitive_query_keys(location)
    if keys:
        return {"evidence": ["Location contains sensitive parameter name(s): " + ", ".join(keys)] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-116",
    "Cacheable authentication challenge",
    "security_headers",
    Severity.LOW,
    description="A 401 response with WWW-Authenticate can be cached, so the challenge may be replayed after credentials change.",
    why="Cached challenges can confuse clients and keep stale authentication state alive.",
    rec="Mark authentication challenges 'Cache-Control: no-store'.",
    headers=["WWW-Authenticate", "Cache-Control"],
    refs=[RFC9111],
    tags=["auth"],
    suggested="Cache-Control: no-store",
)
def cacheable_challenge(ctx):
    if ctx.response.status_code == 401 and ctx.header("www-authenticate") and _cacheable(ctx):
        return {"evidence": [f"WWW-Authenticate: {ctx.header('www-authenticate')[:80]}"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-117",
    "Potentially sensitive cacheable page allows indexing",
    "security_headers",
    Severity.LOW,
    description=(
        "A cacheable page with sensitivity indicators does not ask search engines not to index it "
        "(no X-Robots-Tag and no meta robots noindex)."
    ),
    why="Search engines maintain their own caches; an indexed sensitive page can outlive the application.",
    rec="Send 'X-Robots-Tag: noindex, noarchive' and restrict caching for sensitive pages.",
    headers=["X-Robots-Tag"],
    cwe=[CWE200],
    refs=[OWASP_WSTG_CACHE],
    tags=["indexing", "sensitive"],
    suggested="X-Robots-Tag: noindex, noarchive",
    confidence=Confidence.LOW,
)
def indexable_sensitive(ctx):
    if not ctx.is_any_sensitive or not _cacheable(ctx) or not ctx.response.body:
        return None  # needs the HTML body to check for a meta robots tag
    robots = (ctx.header("x-robots-tag") or "").lower()
    body = ctx.response.body[:4000].lower()
    if "noindex" in robots or "noarchive" in robots or re.search(r'name=["\']robots["\'][^>]*noindex', body):
        return None
    return {"evidence": ["X-Robots-Tag: (missing)", "meta robots noindex: (not found)"]}


@rule(
    "CCA-118",
    "Potentially sensitive cacheable response lacks a Referrer-Policy",
    "security_headers",
    Severity.LOW,
    description="A cacheable sensitive response does not set Referrer-Policy, so full URLs (including query strings) may leak via Referer.",
    why="Sensitive URLs and tokens in referrers are a common leak path that caching amplifies.",
    rec="Send 'Referrer-Policy: no-referrer' (or 'strict-origin-when-cross-origin') on sensitive pages.",
    headers=["Referrer-Policy"],
    refs=[OWASP_WSTG_CACHE],
    tags=["referrer", "sensitive"],
    suggested="Referrer-Policy: no-referrer",
    confidence=Confidence.LOW,
)
def missing_referrer_policy(ctx):
    url = ctx.response.final_url or ctx.response.url
    if ctx.is_any_sensitive and _cacheable(ctx) and not ctx.header("referrer-policy") and "?" in url:
        return {"evidence": ["Referrer-Policy: (missing)", "URL contains a query string"]}
    return None


@rule(
    "CCA-119",
    "Server or framework version disclosed on a cacheable sensitive response",
    "security_headers",
    Severity.INFO,
    description="Server / X-Powered-By headers disclose software versions on a cacheable response with sensitivity indicators.",
    why="Version disclosure eases fingerprinting; cached error pages often retain these headers.",
    rec="Suppress version details (ServerTokens Prod, server_tokens off, remove X-Powered-By).",
    headers=["Server", "X-Powered-By"],
    refs=[RFC9111],
    tags=["fingerprinting", "hygiene"],
    confidence=Confidence.LOW,
)
def version_disclosure(ctx):
    if not ctx.is_any_sensitive:
        return None
    powered = ctx.header("x-powered-by")
    server = ctx.header("server") or ""
    if powered or re.search(r"\d+\.\d+", server):
        return {"evidence": [f"Server: {server or '(missing)'}", f"X-Powered-By: {powered or '(missing)'}"]}
    return None
