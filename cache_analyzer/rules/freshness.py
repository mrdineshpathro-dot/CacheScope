"""
Rule module: freshness lifetime and validators (CCA-050 .. CCA-059).

Implements the RFC 9111 §4.2 freshness model: explicit lifetimes
(max-age / s-maxage / Expires), heuristic freshness, apparent age, and
stale-response detection.
"""
from __future__ import annotations

from cache_analyzer.models import Confidence, Severity
from cache_analyzer.rules.base import (
    CWE524,
    MDN_CC,
    RFC9111,
    RFC9111_FRESHNESS,
    RFC9111_VALIDATION,
    cc_evidence,
    rule,
)
from cache_analyzer.utils.dates import format_duration, parse_http_date

YEAR = 365 * 24 * 3600


def _date_expires(ctx):
    return parse_http_date(ctx.policy.date), parse_http_date(ctx.policy.expires)


@rule(
    "CCA-050",
    "Expires header is invalid or already in the past",
    "freshness",
    Severity.LOW,
    description=(
        "The response relies on Expires, but the value is malformed or earlier than the response "
        "Date. Caches will treat the response as stale and fall back to heuristic freshness or "
        "revalidation, which is easy to misread during review."
    ),
    why="An Expires value in the past is a common leftover that silently changes caching behaviour.",
    rec="Replace Expires with an explicit Cache-Control lifetime, or set a valid future Expires value.",
    headers=["Expires", "Date"],
    refs=[RFC9111_FRESHNESS, MDN_CC],
    tags=["freshness", "legacy"],
    suggested="Cache-Control: max-age=0, must-revalidate",
)
def expires_past(ctx):
    policy = ctx.policy
    if not policy.expires or policy.has_directive("max-age") or policy.has_directive("s-maxage"):
        return None
    date_dt, expires_dt = _date_expires(ctx)
    if expires_dt is not None and (date_dt or ctx.now) < expires_dt:
        return None
    reason = "malformed" if expires_dt is None else "in the past"
    return {
        "confidence": Confidence.HIGH,
        "evidence": [f"Expires: {policy.expires}", f"Date: {policy.date or '(missing)'}"],
        "description": (
            f"The Expires header is {reason} and no max-age/s-maxage directive is present. Caches will "
            "treat the response as stale and may fall back to heuristic freshness or revalidation."
        ),
    }


@rule(
    "CCA-051",
    "Expires and max-age disagree",
    "freshness",
    Severity.LOW,
    description=(
        "Both Expires and max-age are present and describe different lifetimes. max-age takes "
        "precedence for conformant caches, so the Expires value is misleading documentation."
    ),
    why="Divergent lifetimes cause different behaviour between legacy and modern caches.",
    rec="Keep a single source of truth: prefer Cache-Control and remove Expires.",
    headers=["Expires", "Cache-Control"],
    refs=[RFC9111_FRESHNESS, MDN_CC],
    tags=["freshness", "conflict"],
    confidence=Confidence.HIGH,
)
def expires_max_age_conflict(ctx):
    policy = ctx.policy
    max_age = policy.max_age_seconds()
    date_dt, expires_dt = _date_expires(ctx)
    if max_age is None or expires_dt is None:
        return None
    expires_lifetime = int((expires_dt - (date_dt or ctx.now)).total_seconds())
    if abs(expires_lifetime - max_age) <= 60:
        return None
    return {
        "evidence": cc_evidence(ctx) + [f"Expires: {policy.expires}", f"Date: {policy.date or '(missing)'}"],
        "description": (
            f"max-age={max_age}s but Expires implies {expires_lifetime}s relative to Date. max-age wins "
            "for conformant caches, so Expires is misleading."
        ),
    }


@rule(
    "CCA-052",
    "Pragma: no-cache used as a response caching directive",
    "freshness",
    Severity.LOW,
    description=(
        "A Pragma header is present on the response without Cache-Control. Pragma is defined as a "
        "request header (RFC 9111 §5.4); response Pragma has no defined effect on shared caches and "
        "must not be relied on to prevent caching."
    ),
    why="Teams often rely on Pragma: no-cache to stop caching; caches are not required to honour it on responses.",
    rec="Use 'Cache-Control: no-store' (or 'no-cache') on the response instead of Pragma.",
    headers=["Pragma", "Cache-Control"],
    refs=[RFC9111, MDN_CC],
    tags=["legacy", "missing-header"],
    suggested="Cache-Control: no-store",
)
def pragma_response(ctx):
    policy = ctx.policy
    if policy.pragma and policy.raw_cache_control is None:
        return {"confidence": Confidence.HIGH, "evidence": [f"Pragma: {policy.pragma}", "Cache-Control: (missing)"]}
    return None


@rule(
    "CCA-053",
    "Heuristic freshness may apply",
    "freshness",
    Severity.INFO,
    description=(
        "The response has no explicit freshness lifetime but is heuristically cacheable. Caches may "
        "invent a lifetime (RFC 9111 §4.2.2 suggests 10% of the time since Last-Modified, capped at 24h)."
    ),
    why="Heuristic freshness is invisible in most reviews yet controls how long proxies keep the response.",
    rec="State the intended lifetime explicitly with Cache-Control.",
    headers=["Cache-Control", "Last-Modified"],
    refs=[RFC9111_FRESHNESS],
    tags=["freshness", "awareness"],
)
def heuristic_freshness(ctx):
    freshness = ctx.policy.freshness
    if freshness.heuristic:
        return {
            "evidence": [f"Last-Modified: {ctx.policy.last_modified}", "Cache-Control: (no lifetime)"],
            "description": (
                "The response has no explicit freshness lifetime but is heuristically cacheable. A "
                f"conformant cache may keep it for about {format_duration(freshness.lifetime)} "
                "(10% of the time since Last-Modified, capped at 24h)."
            ),
        }
    return None


@rule(
    "CCA-054",
    "Response appears to have been served stale",
    "freshness",
    Severity.MEDIUM,
    description=(
        "The Age header exceeds the response's freshness lifetime, which indicates a cache served a "
        "stale copy (or a cache ignored the origin's lifetime)."
    ),
    why="Stale serving means the cache is not honouring the declared policy; sensitive content may persist beyond its intended window.",
    rec="Verify cache configuration; add 'must-revalidate' (or 'proxy-revalidate') and review CDN TTL overrides.",
    headers=["Age", "Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111_FRESHNESS],
    tags=["freshness", "stale"],
    confidence=Confidence.MEDIUM,
    suggested="Cache-Control: must-revalidate",
)
def served_stale(ctx):
    freshness = ctx.policy.freshness
    if (
        freshness.lifetime is not None
        and freshness.age is not None
        and freshness.age > 0
        and freshness.remaining is not None
        and freshness.remaining <= 0
        and ctx.policy.raw_cache_control is not None
    ):
        return {
            "evidence": [
                f"Age: {freshness.age}",
                f"Freshness lifetime: {freshness.lifetime}s ({freshness.source})",
            ] + cc_evidence(ctx),
            "description": (
                f"Age is {freshness.age}s but the {freshness.source} lifetime is {freshness.lifetime}s, "
                "so the copy is stale. A cache served a stale response or ignored the origin lifetime."
            ),
        }
    return None


@rule(
    "CCA-055",
    "Response was served from a cache (Age > 0)",
    "freshness",
    Severity.INFO,
    description="A positive Age header means the response was served from a cache rather than the origin.",
    why="Useful confirmation that an intermediary cache is in the path for this endpoint.",
    rec="No action required; use this as evidence when reviewing shared-cache exposure.",
    headers=["Age"],
    refs=[RFC9111_FRESHNESS],
    tags=["evidence", "awareness"],
    confidence=Confidence.HIGH,
)
def positive_age(ctx):
    age = ctx.policy.age
    if age is not None and age > 0 and not ctx.is_sensitive:
        return {"evidence": [f"Age: {age}"]}
    return None


@rule(
    "CCA-056",
    "Server clock skew detected",
    "freshness",
    Severity.LOW,
    description=(
        "The response Date header differs from the local clock by more than five minutes. Freshness "
        "calculations that depend on Date (Expires, heuristic freshness, apparent age) become unreliable."
    ),
    why="Clock skew is a common cause of unexpected cache hits, misses and stale content.",
    rec="Synchronise the origin and edge clocks (NTP) and prefer relative lifetimes (max-age) over absolute dates.",
    headers=["Date"],
    refs=[RFC9111_FRESHNESS],
    tags=["freshness", "clock"],
    confidence=Confidence.MEDIUM,
)
def clock_skew(ctx):
    date_dt = parse_http_date(ctx.policy.date)
    if date_dt is None:
        return None
    skew = (ctx.now - date_dt).total_seconds()
    if abs(skew) > 300:
        return {
            "evidence": [f"Date: {ctx.policy.date}", f"Local clock differs by {int(skew)}s"],
            "description": (
                f"The response Date differs from the local clock by {format_duration(abs(skew))}. "
                "Freshness calculations that depend on Date become unreliable."
            ),
        }
    return None


@rule(
    "CCA-057",
    "Cacheable response has no Date header",
    "freshness",
    Severity.INFO,
    description="A cacheable response without a Date header makes freshness and age calculations unreliable.",
    why="Caches use Date to compute apparent age; without it they fall back to local receive time.",
    rec="Ensure the origin (or edge) emits a Date header.",
    headers=["Date"],
    refs=[RFC9111_FRESHNESS],
    tags=["freshness", "awareness"],
    confidence=Confidence.LOW,
)
def missing_date(ctx):
    policy = ctx.policy
    if policy.date is None and policy.shared_cache_permitted and not policy.is_no_store:
        return {"evidence": ["Date: (missing)"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-058",
    "Cacheable response has no validator",
    "freshness",
    Severity.INFO,
    description=(
        "The response can be stored but carries neither ETag nor Last-Modified, so caches cannot "
        "revalidate it; once stale it must be refetched in full."
    ),
    why="Without a validator, stale entries cannot be cheaply revalidated and may be served stale by lenient caches.",
    rec="Emit a strong ETag (or Last-Modified) for cacheable responses, or mark the response no-store.",
    headers=["ETag", "Last-Modified"],
    refs=[RFC9111_VALIDATION],
    tags=["validators", "awareness"],
    confidence=Confidence.LOW,
)
def missing_validator(ctx):
    policy = ctx.policy
    lifetime = policy.freshness.lifetime
    if (
        not policy.is_no_store
        and lifetime is not None
        and lifetime > 0
        and not policy.etag
        and not policy.last_modified
    ):
        return {"evidence": ["ETag: (missing)", "Last-Modified: (missing)"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-059",
    "Freshness lifetime exceeds one year without 'immutable'",
    "freshness",
    Severity.LOW,
    description=(
        "The declared freshness lifetime is longer than a year and the response is not marked "
        "'immutable'. Very long lifetimes are appropriate for fingerprinted static assets, not for "
        "content that can change."
    ),
    why="A year-long lifetime means a single cache-key mistake or stale copy persists for a very long time.",
    rec="Shorten the lifetime, or confirm the resource is content-addressed and mark it 'immutable'.",
    headers=["Cache-Control", "Expires"],
    refs=[RFC9111_FRESHNESS, MDN_CC],
    tags=["freshness"],
)
def excessive_lifetime(ctx):
    policy = ctx.policy
    lifetime = policy.freshness.lifetime
    if lifetime is not None and lifetime > YEAR and not policy.is_immutable:
        return {
            "evidence": cc_evidence(ctx) + [f"Computed lifetime: {format_duration(lifetime)} ({policy.freshness.source})"],
        }
    return None
