"""
Rule module: cookie-aware cache analysis.

This module inspects `Set-Cookie` attributes, but only reports findings
that specifically relate cookies to CACHING behavior -- general cookie
security posture (e.g. missing Secure/HttpOnly outside of a caching
context) is out of scope for this tool.
"""
from __future__ import annotations

from cache_analyzer.models import Confidence, Severity
from cache_analyzer.rules.base import CWE524, CWE525, OWASP_WSTG_CACHE, RFC9111, cc_evidence, rule

_CACHE_SAFE_VARY_TOKENS = ("cookie",)


@rule(
    "CCA-030",
    "Session-related cookie present on a shared-cacheable response without cache-key discrimination",
    "cookies",
    Severity.MEDIUM,
    description=(
        "Session/auth-like cookie(s) were set on a response whose Cache-Control policy appears to "
        "permit shared cache storage, without a 'Vary: Cookie' (or equivalent) header to discriminate "
        "the cache key by identity. Shared caches typically ignore cookies when building a cache key "
        "unless instructed otherwise, which can risk serving one user's response (and their "
        "cookie-driven personalization) to another."
    ),
    why=(
        "If a shared cache stores this response and later replays it to a different client, that "
        "client could receive another user's session-influenced content."
    ),
    rec=(
        "If this response is genuinely user-specific, prefer 'Cache-Control: private' (or 'no-store') "
        "over shared caching. If shared caching is required, ensure the cache key accounts for "
        "identity-relevant request attributes."
    ),
    headers=["Set-Cookie", "Cache-Control", "Vary"],
    cwe=[CWE524],
    refs=[RFC9111, OWASP_WSTG_CACHE],
    tags=["cookies", "shared-cache"],
    suggested="Cache-Control: private, no-store",
)
def session_cookie_shared(ctx):
    response = ctx.response
    policy = ctx.policy
    session_cookies = [c for c in response.cookies if c.looks_session_related()]
    if not session_cookies:
        return None
    varies_by_cookie = any(token in (policy.vary or "").lower() for token in _CACHE_SAFE_VARY_TOKENS)
    if policy.shared_cache_permitted and not varies_by_cookie:
        names = ", ".join(c.name for c in session_cookies)
        evidence = [f"Set-Cookie present for: {names}"] + cc_evidence(ctx)
        evidence.append(f"Vary: {policy.vary}" if policy.vary else "Vary: (missing)")
        return {
            "confidence": Confidence.MEDIUM,
            "evidence": evidence,
            "description": (
                f"Session/auth-like cookie(s) ({names}) were set on a response whose Cache-Control "
                "policy appears to permit shared cache storage, without a 'Vary: Cookie' (or "
                "equivalent) header to discriminate the cache key by identity. Shared caches typically "
                "ignore cookies when building a cache key unless instructed otherwise, which can risk "
                "serving one user's response (and their cookie-driven personalization) to another."
            ),
        }
    return None


@rule(
    "CCA-031",
    "Session-related cookie(s) missing Secure/HttpOnly while response may be cached",
    "cookies",
    Severity.LOW,
    description=(
        "Session-like cookie(s) are missing the Secure and/or HttpOnly attribute. While primarily a "
        "general cookie-security concern, this is noted here because it compounds the impact of any "
        "cache-related exposure of this response."
    ),
    why="Increases the impact of cache-related or transport-related cookie exposure.",
    rec="Set 'Secure' and 'HttpOnly' on session/authentication cookies.",
    headers=["Set-Cookie"],
    cwe=[CWE525],
    refs=[OWASP_WSTG_CACHE],
    tags=["cookies", "browser-cache"],
    confidence=Confidence.LOW,
)
def session_cookie_flags(ctx):
    session_cookies = [c for c in ctx.response.cookies if c.looks_session_related()]
    unprotected = [c for c in session_cookies if not c.secure or not c.http_only]
    if not unprotected:
        return None
    names = ", ".join(c.name for c in unprotected)
    return {
        "evidence": [c.raw for c in unprotected],
        "description": (
            f"Cookie(s) {names} appear session-related and are missing the Secure and/or HttpOnly "
            "attribute. While primarily a general cookie-security concern, this is noted here because "
            "it compounds the impact of any cache-related exposure of this response."
        ),
    }
