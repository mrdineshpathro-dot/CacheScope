"""
Rule module: status-code cacheability and error pages (CCA-140 .. CCA-144).

RFC 9111 §3 defines a set of status codes that are heuristically
cacheable; error pages and authentication responses are often cached by
accident.
"""
from __future__ import annotations

from cache_analyzer.models import Confidence, Severity
from cache_analyzer.parser import HEURISTICALLY_CACHEABLE_STATUS
from cache_analyzer.rules.base import CWE524, RFC9111_STORING, cc_evidence, rule


def _is_static(ctx) -> bool:
    return any(signal.name in {"static_asset", "static_prefix"} for signal in ctx.sensitivity.signals)


@rule(
    "CCA-140",
    "Heuristically cacheable status without an explicit Cache-Control",
    "status",
    Severity.LOW,
    description=(
        "The status code is in the RFC 9111 heuristically cacheable set and the response has no "
        "Cache-Control header, so caches may store it using heuristic freshness."
    ),
    why="Heuristic caching of dynamic responses is a frequent source of unintended shared storage.",
    rec="Send an explicit Cache-Control for every dynamic response.",
    headers=["Cache-Control"],
    refs=[RFC9111_STORING],
    tags=["status", "missing-header"],
    suggested="Cache-Control: no-store",
)
def cacheable_status_no_cc(ctx):
    status = ctx.response.status_code
    if status in HEURISTICALLY_CACHEABLE_STATUS and ctx.policy.raw_cache_control is None and not _is_static(ctx):
        return {
            "evidence": [f"HTTP {status}", "Cache-Control: (missing)"],
            "severity": Severity.INFO if not ctx.is_any_sensitive else Severity.LOW,
        }
    return None


@rule(
    "CCA-141",
    "Authentication or authorization response is cacheable",
    "status",
    Severity.MEDIUM,
    description="A 401/403 response permits caching, so the challenge or denial can be replayed after the client's state changes.",
    why="Cached 401/403 responses can lock users out or, worse, be replayed to other users of a shared cache.",
    rec="Mark 401/403 responses 'Cache-Control: no-store'.",
    headers=["Cache-Control"],
    refs=[RFC9111_STORING],
    tags=["status", "auth"],
    suggested="Cache-Control: no-store",
)
def auth_status_cacheable(ctx):
    status = ctx.response.status_code
    policy = ctx.policy
    if status in (401, 403) and not policy.is_no_store and (
        policy.is_public or (policy.max_age_seconds() or 0) > 0 or policy.s_maxage_seconds() is not None
    ):
        return {"evidence": [f"HTTP {status}"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-142",
    "Error page is shared-cacheable and potentially sensitive",
    "status",
    Severity.MEDIUM,
    description="A 4xx/5xx response with sensitivity indicators may be stored by shared caches.",
    why="Error pages frequently include usernames, IDs, stack traces or internal hostnames, and are cached for long periods by CDNs.",
    rec="Use 'Cache-Control: no-store' for error responses on authenticated or dynamic endpoints.",
    headers=["Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111_STORING],
    tags=["status", "error-page"],
    suggested="Cache-Control: no-store",
)
def error_page_shared(ctx):
    status = ctx.response.status_code
    if status >= 400 and ctx.policy.shared_cache_permitted and ctx.is_any_sensitive:
        return {"evidence": [f"HTTP {status}"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-143",
    "Long-lived 404/410 response on a dynamic application",
    "status",
    Severity.INFO,
    description="A not-found response is cached for more than an hour on a non-static path.",
    why="Long-lived 404s delay recovery when a route is restored, and can be used to keep negative cache entries for probing paths.",
    rec="Keep 404 lifetimes short (seconds to minutes) on dynamic applications.",
    headers=["Cache-Control"],
    refs=[RFC9111_STORING],
    tags=["status", "freshness"],
    confidence=Confidence.LOW,
)
def long_lived_404(ctx):
    status = ctx.response.status_code
    max_age = ctx.policy.max_age_seconds()
    if status in (404, 410) and max_age is not None and max_age > 3600 and not _is_static(ctx):
        return {"evidence": [f"HTTP {status}"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-144",
    "204/206 response without explicit caching directives",
    "status",
    Severity.INFO,
    description="A 204 or 206 response has no Cache-Control; both status codes are heuristically cacheable.",
    why="Partial and no-content responses are often forgotten when cache policy is reviewed.",
    rec="Set an explicit Cache-Control on 204/206 responses.",
    headers=["Cache-Control"],
    refs=[RFC9111_STORING],
    tags=["status", "missing-header"],
    confidence=Confidence.LOW,
)
def no_content_no_cc(ctx):
    status = ctx.response.status_code
    if status in (204, 206) and ctx.policy.raw_cache_control is None:
        return {"evidence": [f"HTTP {status}", "Cache-Control: (missing)"]}
    return None
