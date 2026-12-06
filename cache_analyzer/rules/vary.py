"""
Rule module: Vary and cache-key correctness (CCA-060 .. CCA-069).

`Vary` decides which request headers form the cache key. A missing Vary
is the most common real-world cache-key bug; a Vary on a high-cardinality
or attacker-controlled header fragments the cache or exposes it to
cache-key injection.
"""
from __future__ import annotations

from cache_analyzer.models import Confidence, Severity
from cache_analyzer.rules.base import CWE524, MDN_VARY, RFC9111_VARY, cc_evidence, rule

_COMPRESSIBLE_TYPES = (
    "text/", "application/json", "application/javascript", "application/xml",
    "application/x-javascript", "image/svg+xml", "application/manifest+json",
)
_UNTRUSTED_VARY_HEADERS = {
    "x-forwarded-host", "x-forwarded-for", "x-forwarded-proto", "x-original-url",
    "x-rewrite-url", "x-http-method-override", "x-forwarded-port", "forwarded",
}
_IDENTITY_VARY = {"cookie", "authorization"}


def _cacheable(ctx) -> bool:
    policy = ctx.policy
    return not policy.is_no_store and (policy.shared_cache_permitted or policy.browser_cache_permitted)


@rule(
    "CCA-060",
    "Missing 'Vary: Accept-Encoding' on compressible content",
    "vary",
    Severity.LOW,
    description=(
        "The response has a compressible content type but does not vary on Accept-Encoding. A shared "
        "cache may store the compressed representation and serve it to a client that did not ask for "
        "compression (or vice versa)."
    ),
    why="Content-encoding mismatches break clients and can leak a representation the client cannot decode.",
    rec="Add 'Vary: Accept-Encoding' whenever the origin may compress the response.",
    headers=["Vary", "Content-Encoding", "Content-Type"],
    refs=[RFC9111_VARY, MDN_VARY],
    tags=["cache-key", "encoding"],
    suggested="Vary: Accept-Encoding",
    confidence=Confidence.MEDIUM,
)
def missing_vary_encoding(ctx):
    ct = (ctx.response.content_type or "").lower()
    if not ct.startswith(_COMPRESSIBLE_TYPES):
        return None
    if ctx.policy.vary_has("accept-encoding") or ctx.policy.vary_has("*") or not _cacheable(ctx):
        return None
    return {
        "evidence": [
            f"Content-Type: {ctx.response.content_type}",
            f"Content-Encoding: {ctx.header('content-encoding') or '(missing)'}",
            f"Vary: {ctx.policy.vary or '(missing)'}",
        ]
    }


@rule(
    "CCA-061",
    "Missing 'Vary: Accept-Language' on a localized response",
    "vary",
    Severity.LOW,
    description="The response declares a Content-Language but does not vary on Accept-Language.",
    why="A shared cache may serve one locale's representation to users of another locale.",
    rec="Add 'Vary: Accept-Language' (or use a locale-specific URL).",
    headers=["Vary", "Content-Language"],
    refs=[RFC9111_VARY, MDN_VARY],
    tags=["cache-key", "localization"],
    suggested="Vary: Accept-Language",
)
def missing_vary_language(ctx):
    if ctx.header("content-language") and not ctx.policy.vary_has("accept-language") and not ctx.policy.vary_has("*"):
        return {"evidence": [f"Content-Language: {ctx.header('content-language')}", f"Vary: {ctx.policy.vary or '(missing)'}"]}
    return None


@rule(
    "CCA-062",
    "Response varies on Authorization",
    "vary",
    Severity.INFO,
    description=(
        "'Vary: Authorization' makes the cache key include the credential, which prevents cross-user "
        "replay but also fragments the cache (often one entry per user)."
    ),
    why="Correct for privacy, but usually indicates that shared caching of this endpoint should be reconsidered.",
    rec="Confirm this is intentional; for user-specific content prefer 'Cache-Control: private'.",
    headers=["Vary", "Authorization"],
    refs=[RFC9111_VARY, MDN_VARY],
    tags=["cache-key", "auth"],
)
def vary_authorization(ctx):
    if ctx.policy.vary_has("authorization"):
        return {"evidence": [f"Vary: {ctx.policy.vary}"]}
    return None


@rule(
    "CCA-063",
    "Response varies on Cookie",
    "vary",
    Severity.INFO,
    description=(
        "'Vary: Cookie' includes the full Cookie header in the cache key. It reduces cross-user "
        "replay risk but fragments the cache and is not a substitute for 'private'."
    ),
    why="Cookie values change frequently (analytics, preferences), so hit rates collapse and stale entries multiply.",
    rec="Prefer 'Cache-Control: private' for user-specific responses; use Vary: Cookie only when shared caching is truly required.",
    headers=["Vary", "Cookie"],
    refs=[RFC9111_VARY, MDN_VARY],
    tags=["cache-key", "cookies"],
)
def vary_cookie(ctx):
    if ctx.policy.vary_has("cookie"):
        return {"evidence": [f"Vary: {ctx.policy.vary}"]}
    return None


@rule(
    "CCA-064",
    "'Vary: User-Agent' fragments the cache",
    "vary",
    Severity.LOW,
    description=(
        "The cache key includes User-Agent, one of the highest-cardinality request headers. Most "
        "caches will store a separate entry per browser version."
    ),
    why="Cache hit rates collapse and origin load rises; it is also a weak substitute for proper content negotiation.",
    rec="Vary on a normalized signal (e.g. a device class cookie or a rewritten header) or drop the Vary.",
    headers=["Vary", "User-Agent"],
    refs=[RFC9111_VARY, MDN_VARY],
    tags=["cache-key", "cardinality"],
)
def vary_user_agent(ctx):
    if ctx.policy.vary_has("user-agent"):
        return {"evidence": [f"Vary: {ctx.policy.vary}"], "confidence": Confidence.HIGH}
    return None


@rule(
    "CCA-065",
    "Vary on a client-controlled or high-cardinality header",
    "vary",
    Severity.LOW,
    description=(
        "The cache key includes a header that clients (or proxies) can set arbitrarily, such as "
        "X-Forwarded-Host or X-Original-URL. Attackers who can reach the cache with such a header can "
        "create arbitrary cache entries."
    ),
    why="Unvalidated headers in a cache key are a cache-key injection primitive and fragment the cache.",
    rec="Strip or normalize these headers at the edge before they reach the cache, and do not Vary on them.",
    headers=["Vary"],
    refs=[RFC9111_VARY],
    tags=["cache-key", "injection"],
    confidence=Confidence.MEDIUM,
)
def vary_untrusted(ctx):
    tokens = [t for t in ctx.policy.vary_tokens() if t in _UNTRUSTED_VARY_HEADERS]
    if tokens:
        return {"evidence": [f"Vary: {ctx.policy.vary}", "Untrusted token(s): " + ", ".join(tokens)]}
    return None


@rule(
    "CCA-066",
    "Vary header is empty or malformed",
    "vary",
    Severity.INFO,
    description="The Vary header is present but contains no usable field names.",
    why="A malformed Vary is silently ignored, so the intended cache-key discrimination does not happen.",
    rec="Send a comma-separated list of field names, e.g. 'Vary: Accept-Encoding, Origin'.",
    headers=["Vary"],
    refs=[RFC9111_VARY, MDN_VARY],
    tags=["cache-key", "malformed"],
    confidence=Confidence.HIGH,
)
def vary_malformed(ctx):
    vary = ctx.policy.vary
    if vary is not None and not ctx.policy.vary_tokens():
        return {"evidence": [f"Vary: {vary!r}"]}
    return None


@rule(
    "CCA-067",
    "Identity header in Vary on a shared-cacheable, potentially sensitive response",
    "vary",
    Severity.INFO,
    description=(
        "The response varies on Cookie or Authorization while still permitting shared caching and "
        "showing sensitivity indicators. This can be safe, but only if the cache honours Vary for "
        "every request and the key cannot be bypassed."
    ),
    why="Vary-based isolation is weaker than 'private': not all caches apply Vary consistently, and key normalization differences can collapse entries.",
    rec="For user-specific content prefer 'Cache-Control: private' (or 'no-store') rather than relying on Vary.",
    headers=["Vary", "Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111_VARY],
    tags=["cache-key", "sensitive"],
)
def vary_identity_shared(ctx):
    tokens = [t for t in ctx.policy.vary_tokens() if t in _IDENTITY_VARY]
    if tokens and ctx.policy.shared_cache_permitted and ctx.is_any_sensitive:
        return {"evidence": [f"Vary: {ctx.policy.vary}"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-068",
    "Duplicate field names in Vary",
    "vary",
    Severity.INFO,
    description="The Vary header lists the same field name more than once.",
    why="Harmless for most caches, but indicates header-building logic that may be appending blindly.",
    rec="Emit each field name once.",
    headers=["Vary"],
    refs=[RFC9111_VARY],
    tags=["cache-key", "hygiene"],
    confidence=Confidence.HIGH,
)
def vary_duplicates(ctx):
    tokens = ctx.policy.vary_tokens()
    if len(tokens) != len(set(tokens)):
        return {"evidence": [f"Vary: {ctx.policy.vary}"]}
    return None


@rule(
    "CCA-069",
    "'Vary: *' combined with other field names",
    "vary",
    Severity.LOW,
    description="'Vary: *' must be the sole value; combining it with field names is invalid and may be parsed inconsistently.",
    why="Caches differ in how they treat the malformed value, which can make a response cacheable when it should not be.",
    rec="Send exactly 'Vary: *' or a list of field names.",
    headers=["Vary"],
    refs=[RFC9111_VARY, MDN_VARY],
    tags=["cache-key", "malformed"],
    confidence=Confidence.HIGH,
)
def vary_star_mixed(ctx):
    tokens = ctx.policy.vary_tokens()
    if "*" in tokens and len(tokens) > 1:
        return {"evidence": [f"Vary: {ctx.policy.vary}"]}
    return None
