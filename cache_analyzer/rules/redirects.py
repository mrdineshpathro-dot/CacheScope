"""
Rule module: redirect-chain caching (CCA-145 .. CCA-149).

Redirects are cached aggressively (301/308 by default for a long time),
and a redirect target is often user-specific.
"""
from __future__ import annotations

from cache_analyzer.models import Confidence, Severity
from cache_analyzer.rules.base import CWE524, RFC9111, cc_evidence, rule
from cache_analyzer.utils.net import same_origin
from cache_analyzer.utils.redaction import sensitive_query_keys

_REDIRECT_STATUSES = (301, 302, 303, 307, 308)
_AUTH_REDIRECT_RE = ("/login", "/logout", "/signin", "/sign-in", "/signout", "/sign-out", "/sso", "/oauth")


def _hop_cacheable(headers) -> bool:
    cc = ""
    for key, value in (headers or {}).items():
        if key.lower() == "cache-control":
            cc = value.lower()
    if "no-store" in cc or "private" in cc:
        return False
    return True


def _is_auth_path(url: str) -> bool:
    lowered = (url or "").lower()
    return any(token in lowered for token in _AUTH_REDIRECT_RE)


@rule(
    "CCA-145",
    "Long-lived cached redirect with a user-specific target",
    "redirects",
    Severity.MEDIUM,
    description=(
        "A permanent redirect (301/308) is cached for more than a day and its target or the request "
        "URL carries user-specific or sensitive parameters."
    ),
    why="Browsers and CDNs keep permanent redirects for a long time, so a user-specific target can be replayed to others.",
    rec="Do not cache redirects with user-specific targets; use 'Cache-Control: no-store' or a short lifetime.",
    headers=["Location", "Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111],
    tags=["redirect", "sensitive"],
    suggested="Cache-Control: no-store",
)
def long_lived_redirect(ctx):
    status = ctx.response.status_code
    max_age = ctx.policy.max_age_seconds()
    if status not in (301, 308) or max_age is None or max_age <= 86400:
        return None
    location = ctx.header("location") or ""
    keys = sorted(set(sensitive_query_keys(location) + sensitive_query_keys(ctx.response.url)))
    if keys or ctx.is_sensitive:
        return {"evidence": [f"HTTP {status}", f"Location: {location[:120]}"] + cc_evidence(ctx) + ["Sensitive parameter(s): " + (", ".join(keys) or "none in URL; sensitivity from other signals")]}
    return None


@rule(
    "CCA-146",
    "Cross-origin redirect hop is cacheable",
    "redirects",
    Severity.LOW,
    description="The redirect chain crosses origins and an intermediate hop does not forbid caching.",
    why="Cross-origin redirects are cached by both the browser and shared caches; a cached hop can send users to an unexpected origin.",
    rec="Mark cross-origin redirect hops 'Cache-Control: no-store' unless the redirect is truly static.",
    headers=["Cache-Control", "Location"],
    refs=[RFC9111],
    tags=["redirect", "cross-origin"],
)
def cross_origin_hop(ctx):
    chain = ctx.response.redirect_chain
    if not chain:
        return None
    previous = ctx.response.url
    out = []
    for index, hop in enumerate(chain):
        if previous and hop.url and not same_origin(previous, hop.url) and _hop_cacheable(hop.headers):
            out.append({"evidence": [f"Hop {index + 1}: {previous} -> {hop.url} (cross-origin, cacheable)"]})
        previous = hop.url
    return out or None


@rule(
    "CCA-147",
    "Authentication redirect is cacheable",
    "redirects",
    Severity.MEDIUM,
    description="A redirect on a login/logout/SSO path can be cached.",
    why="Cached authentication redirects can send users to stale IdP endpoints or skip the logout step.",
    rec="Use 'Cache-Control: no-store' on authentication redirects.",
    headers=["Location", "Cache-Control"],
    refs=[RFC9111],
    tags=["redirect", "auth"],
    suggested="Cache-Control: no-store",
)
def auth_redirect_cacheable(ctx):
    status = ctx.response.status_code
    if status not in _REDIRECT_STATUSES or ctx.policy.is_no_store:
        return None
    target = ctx.header("location") or ""
    if _is_auth_path(ctx.response.url) or _is_auth_path(target):
        return {"evidence": [f"HTTP {status}", f"Location: {target[:120]}"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-148",
    "Temporary redirect with an explicit cache lifetime",
    "redirects",
    Severity.LOW,
    description="A 302/303/307 redirect declares a positive caching lifetime.",
    why="Temporary redirects that are cached can keep pointing at a target after it is withdrawn.",
    rec="Use 'no-store' or a very short lifetime for temporary redirects.",
    headers=["Cache-Control"],
    refs=[RFC9111],
    tags=["redirect"],
    confidence=Confidence.LOW,
)
def temporary_redirect_cached(ctx):
    status = ctx.response.status_code
    max_age = ctx.policy.max_age_seconds()
    if status in (302, 303, 307) and max_age is not None and max_age > 0:
        return {"evidence": [f"HTTP {status}"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-149",
    "Redirect hop without Cache-Control",
    "redirects",
    Severity.INFO,
    description="An intermediate redirect hop has no Cache-Control header.",
    why="301/308 responses are cached by default; without explicit directives the lifetime is up to the cache.",
    rec="Set an explicit Cache-Control on every redirect.",
    headers=["Cache-Control"],
    refs=[RFC9111],
    tags=["redirect", "missing-header"],
    confidence=Confidence.LOW,
)
def hop_without_cc(ctx):
    out = []
    for index, hop in enumerate(ctx.response.redirect_chain):
        if hop.status_code in _REDIRECT_STATUSES and not any(k.lower() == "cache-control" for k in (hop.headers or {})):
            out.append({"evidence": [f"Hop {index + 1}: HTTP {hop.status_code} {hop.url} (no Cache-Control)"]})
    return out or None
