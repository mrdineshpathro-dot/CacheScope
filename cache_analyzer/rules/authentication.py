"""
Rule module: authentication-aware caching heuristics.

Per RFC 9111 §3.5 (formerly RFC 7234 §3.2), a shared cache must not use a
stored response to a request with an Authorization header field to satisfy
a later request unless the response contains a response directive that
explicitly allows it: `must-revalidate`, `public`, or `s-maxage`.
"""
from __future__ import annotations

from cache_analyzer.models import Confidence, Severity
from cache_analyzer.rules import severity as sev
from cache_analyzer.rules.base import CWE524, OWASP_WSTG_CACHE, RFC9111_AUTH, cc_evidence, rule

_AUTH_ALLOWED_OVERRIDES = {"public", "must-revalidate", "s-maxage"}


def _auth_evidence(ctx):
    if ctx.request is not None and ctx.request.has_authorization:
        return ["Request header 'Authorization' was present"]
    return ["Authorization header present in the captured header block"]


@rule(
    "CCA-040",
    "Authenticated request response explicitly permits shared caching",
    "authentication",
    Severity.HIGH,
    description=(
        "The request included an Authorization header, and the response's Cache-Control explicitly "
        "includes one of 'public', 'must-revalidate', or 's-maxage', which per RFC 9111 §3.5 permits "
        "shared caches to store an otherwise authorization-gated response."
    ),
    why=(
        "Explicitly allowing shared-cache storage of authenticated responses can expose one "
        "authenticated user's data to another client if the cache key does not fully capture identity."
    ),
    rec=sev.REMEDIATION_AUTHORIZATION_CACHING,
    headers=["Cache-Control", "Authorization"],
    cwe=[CWE524],
    refs=[RFC9111_AUTH, OWASP_WSTG_CACHE],
    tags=["auth", "shared-cache"],
    suggested="Cache-Control: private, no-store",
    confidence=Confidence.HIGH,
)
def auth_shared_override(ctx):
    if not ctx.has_auth:
        return None
    overrides = sorted(set(ctx.policy.directives.keys()) & _AUTH_ALLOWED_OVERRIDES)
    if not overrides:
        return None
    return {
        "evidence": cc_evidence(ctx) + _auth_evidence(ctx),
        "description": (
            "The request included an Authorization header, and the response's Cache-Control "
            "explicitly includes one of 'public', 'must-revalidate', or 's-maxage' ("
            + ", ".join(overrides)
            + "), which per RFC 9111 §3.5 permits shared caches to store an otherwise "
            "authorization-gated response."
        ),
    }


@rule(
    "CCA-041",
    "Authenticated request without explicit shared-cache override",
    "authentication",
    Severity.INFO,
    description=(
        "The request included an Authorization header. No 'public', 'must-revalidate', or 's-maxage' "
        "directive was found, so per RFC 9111 §3.5 shared caches should not use a stored response to "
        "satisfy a later request. This is the expected/safe behavior."
    ),
    why="Confirms the response follows the default, safer caching behavior for authenticated requests.",
    rec="No action required; monitor for future configuration changes.",
    headers=["Cache-Control", "Authorization"],
    refs=[RFC9111_AUTH],
    tags=["auth", "good-practice"],
)
def auth_no_override(ctx):
    if not ctx.has_auth:
        return None
    if set(ctx.policy.directives.keys()) & _AUTH_ALLOWED_OVERRIDES:
        return None
    return {"evidence": cc_evidence(ctx) + _auth_evidence(ctx)}
