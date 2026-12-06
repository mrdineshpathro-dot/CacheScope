"""
Rule module: CDN / shared-cache specific header analysis.

Covers `Surrogate-Control`, `CDN-Cache-Control`, and
`Cloudflare-CDN-Cache-Control`, which can override standard
Cache-Control behavior specifically for CDN/proxy layers.
"""
from __future__ import annotations

from cache_analyzer.models import Confidence, Severity
from cache_analyzer.rules import severity as sev
from cache_analyzer.rules.base import CWE524, MDN_CC, RFC9111, RFC9213, rule, sens_evidence


def _present_cdn_headers(ctx):
    headers = {
        "Surrogate-Control": ctx.policy.surrogate_control,
        "CDN-Cache-Control": ctx.policy.cdn_cache_control,
        "Cloudflare-CDN-Cache-Control": ctx.policy.cloudflare_cdn_cache_control,
    }
    return {name: value for name, value in headers.items() if value}


@rule(
    "CCA-020",
    "CDN-specific caching header may override standard Cache-Control",
    "cdn",
    Severity.MEDIUM,
    description=(
        "A CDN/proxy-specific caching header is present alongside indicators of potentially sensitive "
        "content. These headers (Surrogate-Control, CDN-Cache-Control, Cloudflare-CDN-Cache-Control) "
        "can instruct CDN edge nodes to cache a response independently of the standard Cache-Control "
        "header, which may not be obvious from standard header review alone."
    ),
    why=(
        "CDN-specific directives are easy to overlook during review and can silently widen caching "
        "scope beyond what Cache-Control alone implies."
    ),
    rec="Review CDN/edge configuration to ensure directives applied to this endpoint match its sensitivity. "
        + sev.REMEDIATION_REVIEW_SHARED_CACHE,
    headers=["Surrogate-Control", "CDN-Cache-Control", "Cloudflare-CDN-Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9213, RFC9111, MDN_CC],
    tags=["cdn", "shared-cache"],
    suggested="CDN-Cache-Control: no-store",
)
def cdn_override_sensitive(ctx):
    present = _present_cdn_headers(ctx)
    if not present:
        return None
    permits_storage = any("no-store" not in (value or "").lower() for value in present.values())
    if ctx.is_sensitive and permits_storage:
        evidence = [f"{name}: {value}" for name, value in present.items()]
        return {
            "confidence": ctx.sensitivity.confidence,
            "evidence": evidence + sens_evidence(ctx),
            "affected_headers": list(present.keys()),
        }
    return None


@rule(
    "CCA-021",
    "CDN-specific caching header detected",
    "cdn",
    Severity.INFO,
    description=(
        "A CDN/proxy-specific caching header was detected. No strong sensitive-content indicators were "
        "present, but it is worth confirming this configuration is intentional."
    ),
    why="Awareness item: CDN headers can diverge from standard Cache-Control behavior.",
    rec="No action required if this configuration is intentional.",
    headers=["Surrogate-Control", "CDN-Cache-Control", "Cloudflare-CDN-Cache-Control"],
    refs=[RFC9213],
    tags=["cdn", "awareness"],
    confidence=Confidence.LOW,
)
def cdn_header_detected(ctx):
    present = _present_cdn_headers(ctx)
    if not present:
        return None
    permits_storage = any("no-store" not in (value or "").lower() for value in present.values())
    if ctx.is_sensitive and permits_storage:
        return None  # CCA-020 covers this case
    return {
        "evidence": [f"{name}: {value}" for name, value in present.items()],
        "affected_headers": list(present.keys()),
    }
