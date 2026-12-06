"""
Rule module: targeted / vendor cache control (CCA-090 .. CCA-099).

RFC 9213 ``CDN-Cache-Control`` and vendor equivalents (Surrogate-Control,
Cloudflare-CDN-Cache-Control, X-Accel-Expires ...) let an edge cache a
response that the origin's Cache-Control forbids. These rules compare the
edge policy with the origin policy.
"""
from __future__ import annotations

from typing import Dict, Optional, Tuple

from cache_analyzer.models import Confidence, Severity
from cache_analyzer.parser import parse_cache_control
from cache_analyzer.rules.base import CWE524, MDN_CC, RFC9111, RFC9213, cc_evidence, rule, sens_evidence


def _permits_shared(directives: Dict[str, Optional[str]]) -> bool:
    if "no-store" in directives:
        return False
    if "private" in directives and "s-maxage" not in directives:
        return False
    return True


def _lifetime(directives: Dict[str, Optional[str]]) -> Optional[int]:
    values = []
    for name in ("s-maxage", "max-age"):
        raw = directives.get(name)
        if raw is None:
            continue
        try:
            values.append(int(str(raw).strip('"')))
        except ValueError:
            continue
    return max(values) if values else None


def _compare(ctx, header_value: str) -> Tuple[bool, bool, Optional[int], Optional[int]]:
    """Return (edge_stores, origin_stores, edge_lifetime, origin_lifetime)."""
    origin = ctx.policy.directives
    edge = parse_cache_control(header_value)
    return _permits_shared(edge), _permits_shared(origin), _lifetime(edge), _lifetime(origin)


def _more_permissive(ctx, value: str):
    edge_stores, origin_stores, edge_life, origin_life = _compare(ctx, value)
    if not edge_stores:
        return None
    if not origin_stores:
        return "storage"  # edge stores what the origin forbids
    if edge_life is not None and origin_life is not None and edge_life > origin_life * 2 and edge_life - origin_life > 600:
        return "lifetime"
    return None


def _edge_rule(rule_id, title, header_name, attr):
    @rule(
        rule_id,
        title,
        "targeted",
        Severity.HIGH,
        description=(
            f"{header_name} tells the edge to cache this response more permissively than the origin's "
            "Cache-Control allows. On a response with sensitivity indicators this can expose "
            "user-specific content through a shared cache."
        ),
        why="Targeted cache-control headers are invisible to most reviews and override the policy the application team believes is in force.",
        rec=f"Align {header_name} with the origin policy, or set it to 'no-store' for sensitive endpoints.",
        headers=[header_name, "Cache-Control"],
        cwe=[CWE524],
        refs=[RFC9213, RFC9111, MDN_CC],
        tags=["cdn", "shared-cache", "sensitive"],
        suggested=f"{header_name}: no-store",
        confidence=Confidence.HIGH,
    )
    def _run(ctx):
        value = getattr(ctx.policy, attr)
        if not value or not ctx.is_any_sensitive:
            return None
        verdict = _more_permissive(ctx, value)
        if verdict is None:
            return None
        return {
            "severity": Severity.HIGH if verdict == "storage" else Severity.MEDIUM,
            "evidence": [f"{header_name}: {value}"] + cc_evidence(ctx) + sens_evidence(ctx, 3),
            "description": (
                f"{header_name} permits edge storage while the origin policy "
                + ("forbids shared storage." if verdict == "storage" else "declares a much shorter lifetime.")
            ),
        }

    return _run


_edge_rule("CCA-090", "CDN-Cache-Control is more permissive than Cache-Control", "CDN-Cache-Control", "cdn_cache_control")
_edge_rule("CCA-091", "Surrogate-Control is more permissive than Cache-Control", "Surrogate-Control", "surrogate_control")
_edge_rule(
    "CCA-092",
    "Cloudflare-CDN-Cache-Control is more permissive than Cache-Control",
    "Cloudflare-CDN-Cache-Control",
    "cloudflare_cdn_cache_control",
)


@rule(
    "CCA-093",
    "Targeted-Cache-Control header present",
    "targeted",
    Severity.INFO,
    description="A Targeted-Cache-Control header (draft targeted cache-control) is present.",
    why="Targeted headers change edge behaviour independently of Cache-Control.",
    rec="Confirm the targeted policy matches the endpoint's sensitivity.",
    headers=["Targeted-Cache-Control"],
    refs=[RFC9213],
    tags=["cdn", "awareness"],
    confidence=Confidence.LOW,
)
def targeted_present(ctx):
    if ctx.policy.targeted_cache_control:
        return {"evidence": [f"Targeted-Cache-Control: {ctx.policy.targeted_cache_control}"]}
    return None


@rule(
    "CCA-094",
    "Cache-key tagging header on potentially sensitive content",
    "targeted",
    Severity.LOW,
    description=(
        "Surrogate-Key / X-Cache-Key tags are present on a response with sensitivity indicators. "
        "Tags group cache entries; a tag shared between users can purge or serve entries across them."
    ),
    why="Cache-key tags that are too coarse are a frequent cause of cross-user cache behaviour.",
    rec="Ensure tags never group user-specific entries; avoid tagging sensitive responses.",
    headers=["Surrogate-Key", "X-Cache-Key"],
    cwe=[CWE524],
    refs=[RFC9213],
    tags=["cdn", "cache-key"],
)
def surrogate_key(ctx):
    keys = [f"{name}: {value}" for name, value in (("Surrogate-Key", ctx.policy.surrogate_key), ("X-Cache-Key", ctx.policy.x_cache_key)) if value]
    if keys and ctx.is_any_sensitive:
        return {"evidence": keys}
    return None


@rule(
    "CCA-095",
    "CF-Edge-Cache override present",
    "targeted",
    Severity.LOW,
    description="A Cloudflare CF-Edge-Cache header overrides edge caching behaviour for this response.",
    why="Edge overrides bypass the origin Cache-Control and are easy to miss.",
    rec="Review the CF-Edge-Cache value against the endpoint's sensitivity.",
    headers=["CF-Edge-Cache"],
    refs=[RFC9213],
    tags=["cdn", "cloudflare"],
)
def cf_edge_cache(ctx):
    if ctx.policy.cf_edge_cache:
        return {"evidence": [f"CF-Edge-Cache: {ctx.policy.cf_edge_cache}"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-096",
    "X-Accel-Expires overrides Cache-Control for the Nginx proxy cache",
    "targeted",
    Severity.MEDIUM,
    description=(
        "X-Accel-Expires instructs an Nginx proxy cache to keep the response for a different period "
        "than Cache-Control declares (or to cache a response the origin marked private/no-store)."
    ),
    why="X-Accel-Expires takes precedence over Cache-Control in Nginx, so the proxy can store what the origin forbade.",
    rec="Remove X-Accel-Expires or set it to 0 for sensitive responses.",
    headers=["X-Accel-Expires", "Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111],
    tags=["proxy", "nginx", "shared-cache"],
    suggested="X-Accel-Expires: 0",
    confidence=Confidence.HIGH,
)
def x_accel_expires(ctx):
    value = ctx.policy.x_accel_expires
    if not value:
        return None
    try:
        seconds = int(value.strip())
    except ValueError:
        return {"evidence": [f"X-Accel-Expires: {value}"], "severity": Severity.LOW}
    origin_forbids = ctx.policy.is_no_store or (ctx.policy.is_private and ctx.policy.s_maxage_seconds() is None)
    max_age = ctx.policy.max_age_seconds()
    if seconds > 0 and (origin_forbids or (max_age is not None and seconds > max_age * 2)):
        return {"evidence": [f"X-Accel-Expires: {value}"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-097",
    "Origin proxy cache-status header present",
    "targeted",
    Severity.INFO,
    description="An X-Proxy-Cache header (Nginx) reports the proxy cache state for this response.",
    why="Useful evidence about an origin-side proxy cache.",
    rec="No action required; include this cache in the review.",
    headers=["X-Proxy-Cache"],
    refs=[RFC9111],
    tags=["proxy", "evidence"],
    confidence=Confidence.LOW,
)
def x_proxy_cache(ctx):
    if ctx.policy.x_proxy_cache:
        return {"evidence": [f"X-Proxy-Cache: {ctx.policy.x_proxy_cache}"]}
    return None


@rule(
    "CCA-098",
    "CDN cache header without vendor identification",
    "targeted",
    Severity.INFO,
    description="A CDN-specific cache header is present but no CDN vendor could be fingerprinted.",
    why="Without vendor identification the precedence rules cannot be confirmed.",
    rec="Identify the edge provider and verify which header wins.",
    headers=["CDN-Cache-Control", "Surrogate-Control"],
    refs=[RFC9213],
    tags=["cdn", "awareness"],
    confidence=Confidence.LOW,
)
def cdn_without_vendor(ctx):
    has_cdn_header = any((ctx.policy.cdn_cache_control, ctx.policy.surrogate_control, ctx.policy.cloudflare_cdn_cache_control))
    if has_cdn_header and (ctx.vendor is None or ctx.vendor.category not in {"cdn", "proxy"}):
        return {"evidence": cc_evidence(ctx)}
    return None


@rule(
    "CCA-099",
    "CDN cache headers disagree with each other",
    "targeted",
    Severity.LOW,
    description="Surrogate-Control and CDN-Cache-Control declare different lifetimes or storage rules.",
    why="Different edges honour different headers, so the same response can be cached for different periods.",
    rec="Use a single targeted header, or make the values consistent.",
    headers=["Surrogate-Control", "CDN-Cache-Control"],
    refs=[RFC9213],
    tags=["cdn", "conflict"],
)
def cdn_headers_disagree(ctx):
    values = [v for v in (ctx.policy.surrogate_control, ctx.policy.cdn_cache_control) if v]
    if len(values) < 2:
        return None
    lifetimes = {_lifetime(parse_cache_control(v)) for v in values}
    storage = {_permits_shared(parse_cache_control(v)) for v in values}
    if len(lifetimes) > 1 or len(storage) > 1:
        return {
            "evidence": [f"Surrogate-Control: {ctx.policy.surrogate_control}", f"CDN-Cache-Control: {ctx.policy.cdn_cache_control}"]
        }
    return None
