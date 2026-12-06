"""
Rule module: sensitive-content vs. cache-policy interaction.

This is the core of the analyzer -- it never claims that sensitive data
*definitely* exists, nor that a `public` directive is automatically a
confirmed vulnerability. It expresses findings as likelihoods with an
explicit confidence level and a clear rationale.
"""
from __future__ import annotations

from cache_analyzer.models import Confidence, SensitivityLevel, Severity
from cache_analyzer.rules import severity as sev
from cache_analyzer.rules.base import (
    CWE524,
    CWE525,
    MDN_CC,
    OWASP_WSTG_CACHE,
    RFC9111,
    SENSITIVE_LEVELS,
    cc_evidence,
    rule,
    sens_evidence,
)

_SHARED_REFS = [RFC9111, MDN_CC, OWASP_WSTG_CACHE]


@rule(
    "CCA-001",
    "Potentially sensitive response is publicly cacheable",
    "sensitive_content",
    Severity.HIGH,
    description=(
        "This response shows indicators of potentially sensitive or user-specific content, and its "
        "Cache-Control policy explicitly permits storage by shared caches (public). Potentially "
        "sensitive response appears cacheable by shared caches, which could result in one user's "
        "response being served to another user if the cache key does not sufficiently vary by identity."
    ),
    why=(
        "Shared caches (CDNs, reverse proxies, corporate proxies) may store and later serve this "
        "response to a different user, potentially exposing personal information, session context, "
        "or internal identifiers."
    ),
    rec=sev.REMEDIATION_REVIEW_SHARED_CACHE + "\n\n" + sev.REMEDIATION_PRIVATE_SHORT,
    headers=["Cache-Control"],
    cwe=[CWE524],
    refs=_SHARED_REFS,
    tags=["shared-cache", "sensitive"],
    suggested="Cache-Control: private, no-store",
)
def sensitive_public(ctx):
    if ctx.sensitivity.level in SENSITIVE_LEVELS and ctx.policy.is_public:
        return {"confidence": ctx.sensitivity.confidence, "evidence": cc_evidence(ctx) + sens_evidence(ctx)}
    return None


@rule(
    "CCA-002",
    "Potentially sensitive response appears cacheable by shared caches",
    "sensitive_content",
    Severity.HIGH,
    description=(
        "This response shows strong indicators of sensitive or user-specific content. Although "
        "'public' is not explicitly set, the combination of headers present (e.g. s-maxage, CDN cache "
        "headers, or the absence of restrictive directives) suggests a shared cache may still be "
        "permitted to store this response."
    ),
    why=(
        "Shared-cache storage of user-specific content can lead to cross-user data exposure even "
        "without an explicit 'public' directive, particularly with CDN-specific override headers."
    ),
    rec=sev.REMEDIATION_REVIEW_SHARED_CACHE,
    headers=["Cache-Control", "Surrogate-Control", "CDN-Cache-Control"],
    cwe=[CWE524],
    refs=_SHARED_REFS,
    tags=["shared-cache", "sensitive"],
    suggested="Cache-Control: private, no-store",
)
def sensitive_shared(ctx):
    policy = ctx.policy
    if ctx.sensitivity.level == SensitivityLevel.HIGH and policy.shared_cache_permitted and not policy.is_public:
        return {"confidence": ctx.sensitivity.confidence, "evidence": cc_evidence(ctx) + sens_evidence(ctx)}
    return None


@rule(
    "CCA-003",
    "Potentially sensitive response is missing a Cache-Control header",
    "sensitive_content",
    Severity.MEDIUM,
    description=(
        "No Cache-Control header was present on a response with indicators of sensitive or "
        "user-specific content. Without an explicit directive, caching behavior depends on "
        "client/proxy heuristics (e.g. Expires, Last-Modified) and may be inconsistent or overly "
        "permissive."
    ),
    why=(
        "Relying on implicit/heuristic caching behavior for sensitive content can lead to unintended "
        "caching by browsers or intermediary caches."
    ),
    rec=sev.REMEDIATION_GENERIC_REVIEW + "\n\n" + sev.REMEDIATION_PRIVATE_SHORT,
    headers=["Cache-Control"],
    cwe=[CWE524],
    refs=_SHARED_REFS,
    tags=["missing-header", "sensitive"],
    suggested="Cache-Control: private, no-store",
)
def sensitive_missing_cc(ctx):
    if ctx.sensitivity.level in SENSITIVE_LEVELS and ctx.policy.raw_cache_control is None:
        return {"confidence": ctx.sensitivity.confidence, "evidence": sens_evidence(ctx)}
    return None


@rule(
    "CCA-004",
    "Long max-age on potentially sensitive, non-private response",
    "sensitive_content",
    Severity.MEDIUM,
    description=(
        "The response specifies a long max-age without a 'private' directive, on a response with "
        "indicators of sensitive content. Long cache lifetimes increase the window during which a "
        "stale or misdirected cached copy could be served."
    ),
    why=(
        "A long cache lifetime magnifies the impact of any cache-key or scoping mistake, and "
        "increases exposure time for stale sensitive data."
    ),
    rec=sev.REMEDIATION_REVIEW_SHARED_CACHE,
    headers=["Cache-Control"],
    cwe=[CWE524],
    refs=_SHARED_REFS,
    tags=["freshness", "sensitive"],
    suggested="Cache-Control: private, max-age=300",
)
def sensitive_long_max_age(ctx):
    policy = ctx.policy
    max_age = policy.max_age_seconds()
    if ctx.sensitivity.level in SENSITIVE_LEVELS and max_age is not None and max_age > 3600 and not policy.is_private:
        return {
            "confidence": Confidence.MEDIUM,
            "evidence": cc_evidence(ctx) + sens_evidence(ctx),
            "description": (
                f"The response specifies max-age={max_age} seconds (~{round(max_age / 3600, 1)}h) "
                "without a 'private' directive, on a response with indicators of sensitive content. "
                "Long cache lifetimes increase the window during which a stale or misdirected cached "
                "copy could be served."
            ),
        }
    return None


@rule(
    "CCA-005",
    "s-maxage present on potentially user-specific content",
    "sensitive_content",
    Severity.MEDIUM,
    description=(
        "The response sets s-maxage, which specifically targets shared caches, on content that shows "
        "indicators of being user-specific. Shared caches generally ignore 'private' when 's-maxage' "
        "is present, which can widen exposure."
    ),
    why=(
        "s-maxage explicitly instructs shared/proxy caches on how long to retain a response, which is "
        "risky if the response is not safe to share across users."
    ),
    rec=sev.REMEDIATION_REVIEW_SHARED_CACHE,
    headers=["Cache-Control"],
    cwe=[CWE524],
    refs=_SHARED_REFS,
    tags=["shared-cache", "sensitive"],
    suggested="Cache-Control: private, no-store",
)
def sensitive_s_maxage(ctx):
    s_maxage = ctx.policy.s_maxage_seconds()
    if ctx.sensitivity.level in SENSITIVE_LEVELS and s_maxage is not None:
        return {
            "confidence": ctx.sensitivity.confidence,
            "evidence": cc_evidence(ctx) + sens_evidence(ctx),
            "description": (
                f"The response sets s-maxage={s_maxage}, which specifically targets shared caches, on "
                "content that shows indicators of being user-specific. Shared caches generally ignore "
                "'private' when 's-maxage' is present, which can widen exposure."
            ),
        }
    return None


@rule(
    "CCA-006",
    "Explicit no-store directive on potentially sensitive content",
    "sensitive_content",
    Severity.INFO,
    description=(
        "The response explicitly disables caching via 'no-store', which is a strong, appropriate "
        "control for sensitive content."
    ),
    why="Confirms caching is explicitly disabled for this response.",
    rec="No action required; this reflects a safe default.",
    headers=["Cache-Control"],
    refs=[RFC9111, MDN_CC],
    tags=["good-practice"],
    confidence=Confidence.LOW,
)
def sensitive_no_store(ctx):
    if ctx.is_any_sensitive and ctx.policy.is_no_store:
        return {"evidence": cc_evidence(ctx)}
    return None


@rule(
    "CCA-007",
    "Private caching directive limits exposure on potentially sensitive content",
    "sensitive_content",
    Severity.LOW,
    description=(
        "The response specifies 'private', restricting caching to the end-user's browser and "
        "excluding shared caches. This is a reasonable control, though verify the max-age is "
        "appropriate for the sensitivity of the content."
    ),
    why="Reduces (but does not eliminate) caching-related exposure risk.",
    rec=sev.REMEDIATION_GENERIC_REVIEW,
    headers=["Cache-Control"],
    cwe=[CWE525],
    refs=[RFC9111, MDN_CC, OWASP_WSTG_CACHE],
    tags=["browser-cache"],
    confidence=Confidence.LOW,
)
def sensitive_private(ctx):
    policy = ctx.policy
    if ctx.is_any_sensitive and not policy.is_no_store and policy.is_private and policy.s_maxage_seconds() is None:
        return {"evidence": cc_evidence(ctx)}
    return None


@rule(
    "CCA-008",
    "Short-lived cache configuration observed",
    "sensitive_content",
    Severity.INFO,
    description="max-age is a relatively short cache lifetime, limiting the window of potential exposure.",
    why="Short cache lifetimes reduce -- but do not eliminate -- risk.",
    rec=sev.REMEDIATION_GENERIC_REVIEW,
    headers=["Cache-Control"],
    refs=[RFC9111, MDN_CC],
    tags=["good-practice"],
    confidence=Confidence.LOW,
)
def sensitive_short_lived(ctx):
    policy = ctx.policy
    max_age = policy.max_age_seconds()
    if (
        ctx.is_any_sensitive
        and not policy.is_no_store
        and not (policy.is_private and policy.s_maxage_seconds() is None)
        and max_age is not None
        and max_age <= 300
    ):
        return {
            "evidence": cc_evidence(ctx),
            "description": (
                f"max-age={max_age} seconds is a relatively short cache lifetime, limiting the window "
                "of potential exposure if the response were cached inappropriately."
            ),
        }
    return None


@rule(
    "CCA-009",
    "No sensitive-content indicators detected",
    "sensitive_content",
    Severity.INFO,
    description=(
        "The available heuristics (URL pattern, headers, request context, and optionally a capped body "
        "sample) did not surface indicators that this response contains sensitive, user-specific "
        "content. This does not guarantee the response is non-sensitive -- it only reflects the limits "
        "of passive heuristic analysis."
    ),
    why="Helps prioritize review effort toward higher-likelihood findings.",
    rec=sev.REMEDIATION_GENERIC_REVIEW,
    refs=[RFC9111],
    tags=["awareness"],
    confidence=Confidence.LOW,
)
def no_sensitive_indicators(ctx):
    if ctx.sensitivity.level == SensitivityLevel.NONE:
        return {"evidence": sens_evidence(ctx)}
    return None
