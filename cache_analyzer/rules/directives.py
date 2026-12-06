"""
Rule module: directive coverage (CCA-070 .. CCA-079).

Checks the directives the original engine did not look at: revalidation
requirements, stale windows, field-scoped directives, lifetime
divergence, and duplicate/unknown directives.
"""
from __future__ import annotations

from cache_analyzer.models import Confidence, Severity
from cache_analyzer.rules.base import CWE524, MDN_CC, RFC9111, cc_evidence, rule
from cache_analyzer.utils.dates import format_duration

_KNOWN_DIRECTIVES = {
    "max-age", "s-maxage", "no-cache", "no-store", "no-transform", "must-revalidate",
    "proxy-revalidate", "public", "private", "immutable", "stale-while-revalidate",
    "stale-if-error", "must-understand", "max-stale", "min-fresh", "only-if-cached",
}


@rule(
    "CCA-070",
    "No 'must-revalidate' on a potentially sensitive cached response",
    "directives",
    Severity.LOW,
    description=(
        "The response can be cached and shows sensitivity indicators but does not require "
        "revalidation. Lenient caches may serve it stale after the lifetime expires."
    ),
    why="Without must-revalidate, some caches serve stale content when the origin is unreachable or under load.",
    rec="Add 'must-revalidate' (and 'proxy-revalidate' for shared caches) or use 'no-store'.",
    headers=["Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111, MDN_CC],
    tags=["revalidation", "sensitive"],
    suggested="Cache-Control: private, must-revalidate",
)
def missing_must_revalidate(ctx):
    policy = ctx.policy
    max_age = policy.max_age_seconds()
    if ctx.is_any_sensitive and max_age is not None and max_age > 0 and not policy.must_revalidate and not policy.is_no_store:
        return {"evidence": cc_evidence(ctx)}
    return None


@rule(
    "CCA-071",
    "Shared caches may serve stale copies (no 'proxy-revalidate')",
    "directives",
    Severity.LOW,
    description=(
        "Shared caching appears permitted on a potentially sensitive response without "
        "'proxy-revalidate', so proxies may serve stale copies in some conditions."
    ),
    why="proxy-revalidate is the only directive that forbids stale serving by shared caches specifically.",
    rec="Add 'proxy-revalidate' or restrict the response with 'private' / 'no-store'.",
    headers=["Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111, MDN_CC],
    tags=["revalidation", "shared-cache"],
    suggested="Cache-Control: private, proxy-revalidate",
)
def missing_proxy_revalidate(ctx):
    policy = ctx.policy
    if ctx.is_any_sensitive and policy.shared_cache_permitted and not policy.proxy_revalidate and not policy.must_revalidate and not policy.is_no_store:
        return {"evidence": cc_evidence(ctx)}
    return None


@rule(
    "CCA-072",
    "'stale-while-revalidate' widens the window for potentially sensitive content",
    "directives",
    Severity.MEDIUM,
    description=(
        "stale-while-revalidate lets caches serve a stale response for the given number of seconds "
        "after expiry while refreshing in the background. On sensitive content this extends exposure "
        "beyond the declared lifetime."
    ),
    why="The effective window is max-age + stale-while-revalidate, which is easy to overlook.",
    rec="Remove stale-while-revalidate from sensitive responses, or account for the wider window.",
    headers=["Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111, MDN_CC],
    tags=["freshness", "sensitive"],
)
def swr_sensitive(ctx):
    swr = ctx.policy.swr_seconds()
    if swr is not None and swr > 0 and ctx.is_any_sensitive:
        return {"evidence": cc_evidence(ctx) + [f"stale-while-revalidate={swr} ({format_duration(swr)})"]}
    return None


@rule(
    "CCA-073",
    "'stale-if-error' may serve stale sensitive content during outages",
    "directives",
    Severity.LOW,
    description=(
        "stale-if-error lets caches serve a stale response when the origin errors. On sensitive "
        "content this can resurface data the origin intended to withdraw."
    ),
    why="Revocation and logout flows may be bypassed while the origin is unavailable.",
    rec="Remove stale-if-error from sensitive endpoints, or keep the window very small.",
    headers=["Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111, MDN_CC],
    tags=["freshness", "sensitive"],
)
def sie_sensitive(ctx):
    sie = ctx.policy.sie_seconds()
    if sie is not None and sie > 0 and ctx.is_any_sensitive:
        return {"evidence": cc_evidence(ctx) + [f"stale-if-error={sie} ({format_duration(sie)})"]}
    return None


@rule(
    "CCA-074",
    "Field-scoped 'private' / 'no-cache' directive in use",
    "directives",
    Severity.INFO,
    description=(
        "A field-scoped directive restricts caching (private) or requires revalidation (no-cache) for "
        "named header fields only. Support varies, and the remainder of the response stays cacheable."
    ),
    why="Field-scoped directives are frequently misunderstood; some caches ignore the field list.",
    rec="Verify edge support; for sensitive responses prefer an unqualified 'private' or 'no-store'.",
    headers=["Cache-Control"],
    refs=[RFC9111, MDN_CC],
    tags=["directives", "awareness"],
)
def field_scoped(ctx):
    out = []
    for name in ("private", "no-cache"):
        value = ctx.policy.directive_value(name)
        if value:
            out.append({"evidence": cc_evidence(ctx) + [f"{name} is scoped to field(s): {value}"]})
    return out or None


@rule(
    "CCA-075",
    "s-maxage is much longer than max-age on potentially sensitive content",
    "directives",
    Severity.LOW,
    description=(
        "Shared caches are told to keep the response far longer than browsers. On sensitive content "
        "this means the shared copy outlives the browser copy by a large margin."
    ),
    why="Divergent lifetimes are a common source of 'the CDN still has it' incidents.",
    rec="Align s-maxage with max-age, or drop s-maxage so 'private' applies to shared caches.",
    headers=["Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111, MDN_CC],
    tags=["freshness", "shared-cache"],
)
def smaxage_divergence(ctx):
    policy = ctx.policy
    max_age, s_maxage = policy.max_age_seconds(), policy.s_maxage_seconds()
    if (
        ctx.is_any_sensitive
        and max_age is not None
        and s_maxage is not None
        and s_maxage > max_age * 10
        and s_maxage - max_age > 600
    ):
        return {"evidence": cc_evidence(ctx) + [f"max-age={max_age}s vs s-maxage={s_maxage}s"]}
    return None


@rule(
    "CCA-076",
    "'immutable' on content that is not a fingerprinted static asset",
    "directives",
    Severity.LOW,
    description=(
        "'immutable' tells browsers never to revalidate during the lifetime. On dynamic or "
        "user-specific content, users can be stuck with a stale page until a hard refresh."
    ),
    why="immutable on mutable content causes confusing staleness and can retain outdated sensitive data.",
    rec="Reserve 'immutable' for content-addressed assets; remove it elsewhere.",
    headers=["Cache-Control"],
    refs=[MDN_CC],
    tags=["directives", "browser-cache"],
)
def immutable_misuse(ctx):
    policy = ctx.policy
    if not policy.is_immutable:
        return None
    static = any(signal.name in {"static_asset", "static_prefix"} for signal in ctx.sensitivity.signals)
    if ctx.is_any_sensitive or not static:
        return {"evidence": cc_evidence(ctx)}
    return None


@rule(
    "CCA-077",
    "'no-store' combined with 'public'",
    "directives",
    Severity.LOW,
    description="'no-store' forbids storage while 'public' explicitly invites shared storage; caches resolve this inconsistently.",
    why="Contradictory directives make the effective policy depend on the cache implementation.",
    rec="Remove 'public' when 'no-store' is intended.",
    headers=["Cache-Control"],
    refs=[RFC9111, MDN_CC],
    tags=["conflict"],
    confidence=Confidence.HIGH,
)
def no_store_public(ctx):
    if ctx.policy.is_no_store and ctx.policy.is_public:
        return {"evidence": cc_evidence(ctx)}
    return None


@rule(
    "CCA-078",
    "Duplicate Cache-Control directives",
    "directives",
    Severity.LOW,
    description=(
        "The same directive appears more than once in Cache-Control. Parsers differ (first-wins vs "
        "last-wins), so the effective policy may not be what the configuration author intended."
    ),
    why="Duplicate max-age values are a classic cause of surprising TTLs at the edge.",
    rec="Emit each directive exactly once.",
    headers=["Cache-Control"],
    refs=[RFC9111],
    tags=["conflict", "hygiene"],
    confidence=Confidence.HIGH,
)
def duplicate_directives(ctx):
    duplicates = ctx.policy.duplicate_directives
    if duplicates:
        return {"evidence": cc_evidence(ctx) + ["Duplicated: " + ", ".join(duplicates)]}
    return None


@rule(
    "CCA-079",
    "Unknown or extension Cache-Control directives present",
    "directives",
    Severity.INFO,
    description="Cache-Control contains directives outside the standard set; these are extension directives.",
    why="Extension directives may be honoured by some caches and ignored by others.",
    rec="Confirm each extension directive is intentional and documented.",
    headers=["Cache-Control"],
    refs=[RFC9111],
    tags=["directives", "awareness"],
    confidence=Confidence.LOW,
)
def unknown_directives(ctx):
    unknown = sorted(name for name in ctx.policy.directives if name not in _KNOWN_DIRECTIVES)
    if unknown:
        return {"evidence": cc_evidence(ctx) + ["Extension directive(s): " + ", ".join(unknown)]}
    return None
