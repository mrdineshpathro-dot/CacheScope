"""
Rule module: Cache-Control directive-level correctness and quality checks.

These rules focus on the directives themselves (conflicts, malformed
values, unusual combinations) rather than on sensitive-content
correlation, which lives in `sensitive_content.py`.
"""
from __future__ import annotations

from typing import List

from cache_analyzer.models import Confidence, Severity
from cache_analyzer.rules.base import MDN_CC, MDN_VARY, RFC9111, cc_evidence, rule

_NUMERIC_DIRECTIVES = ("max-age", "s-maxage", "stale-while-revalidate", "stale-if-error")


@rule(
    "CCA-010",
    "Conflicting 'public' and 'private' directives",
    "cache_control",
    Severity.LOW,
    description=(
        "Both 'public' and 'private' directives are present in the same Cache-Control header. Caches "
        "may resolve this ambiguity inconsistently -- some implementations prioritize 'private'."
    ),
    why="Ambiguous directives can lead to inconsistent caching behavior across different clients, proxies, and CDNs.",
    rec="Specify only one of 'public' or 'private' to avoid ambiguity.",
    headers=["Cache-Control"],
    refs=[RFC9111, MDN_CC],
    tags=["conflict"],
    confidence=Confidence.HIGH,
)
def public_private_conflict(ctx):
    if ctx.policy.is_public and ctx.policy.is_private:
        return {"evidence": cc_evidence(ctx)}
    return None


@rule(
    "CCA-011",
    "'no-store' combined with max-age/s-maxage",
    "cache_control",
    Severity.LOW,
    description=(
        "'no-store' instructs caches not to store the response at all, making any accompanying "
        "max-age/s-maxage value redundant. This usually indicates leftover or copy-pasted configuration."
    ),
    why="Redundant directives can mask the intended policy and confuse future maintainers.",
    rec="Remove max-age/s-maxage when 'no-store' is intended, or remove 'no-store' if caching is intended.",
    headers=["Cache-Control"],
    refs=[RFC9111, MDN_CC],
    tags=["conflict"],
    confidence=Confidence.MEDIUM,
)
def no_store_with_lifetime(ctx):
    policy = ctx.policy
    if policy.is_no_store and (policy.max_age_seconds() is not None or policy.s_maxage_seconds() is not None):
        return {"evidence": cc_evidence(ctx)}
    return None


@rule(
    "CCA-012",
    "'Vary: *' disables effective caching",
    "cache_control",
    Severity.INFO,
    description=(
        "A 'Vary: *' header indicates the response varies on criteria that cannot be captured in a "
        "cache key, effectively making the response uncacheable by conformant shared caches."
    ),
    why="Confirms shared caches should not store/reuse this response.",
    rec="No action required if this is intentional.",
    headers=["Vary"],
    refs=[RFC9111, MDN_VARY],
    tags=["awareness"],
)
def vary_star(ctx):
    vary = ctx.policy.vary
    if vary and vary.strip() == "*":
        return {"evidence": [f"Vary: {vary}"]}
    return None


@rule(
    "CCA-013",
    "'immutable' used with a short max-age",
    "cache_control",
    Severity.INFO,
    description=(
        "'immutable' instructs browsers to skip revalidation entirely for the lifetime of the cache "
        "entry, but max-age is short. This combination is unusual: 'immutable' is typically paired "
        "with long-lived, versioned/fingerprinted assets."
    ),
    why="May indicate a copy-pasted policy that doesn't match the resource's update frequency.",
    rec="Confirm this resource genuinely never changes within its cache lifetime.",
    headers=["Cache-Control"],
    refs=[MDN_CC],
    tags=["awareness"],
    confidence=Confidence.LOW,
)
def immutable_short_max_age(ctx):
    policy = ctx.policy
    max_age = policy.max_age_seconds()
    if policy.is_immutable and max_age is not None and max_age < 86400:
        return {
            "evidence": cc_evidence(ctx),
            "description": (
                f"'immutable' instructs browsers to skip revalidation entirely for the lifetime of the "
                f"cache entry, but max-age is only {max_age} seconds. This combination is unusual: "
                "'immutable' is typically paired with long-lived, versioned/fingerprinted assets."
            ),
        }
    return None


@rule(
    "CCA-014",
    "Malformed numeric directive value",
    "cache_control",
    Severity.LOW,
    description="A numeric Cache-Control directive has a non-numeric or negative value.",
    why="Malformed directives can silently fail, leading to unintended caching behavior.",
    rec="Ensure the directive is a non-negative integer representing seconds.",
    headers=["Cache-Control"],
    refs=[RFC9111, MDN_CC],
    tags=["malformed"],
)
def malformed_numeric(ctx):
    policy = ctx.policy
    if policy.raw_cache_control is None:
        return None
    out: List[dict] = []
    for directive in _NUMERIC_DIRECTIVES:
        if not policy.has_directive(directive):
            continue
        value = policy.directive_value(directive)
        if value is None:
            continue
        try:
            parsed = int(value)
            reason = "negative value" if parsed < 0 else None
        except ValueError:
            reason = "non-numeric value"
        if reason:
            out.append(
                {
                    "evidence": cc_evidence(ctx),
                    "title": f"Malformed '{directive}' directive value",
                    "description": (
                        f"The '{directive}' directive has a {reason} ('{value}'). Clients and caches may "
                        "ignore this directive entirely or fall back to default caching heuristics, "
                        "which can produce unexpected behavior."
                    ),
                    "recommendation": f"Ensure '{directive}' is a non-negative integer representing seconds.",
                }
            )
    return out or None
