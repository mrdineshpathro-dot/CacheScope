"""
Rule module: CORS x cache interaction (CCA-100 .. CCA-109).

Cross-origin readability and shared caching compound: a cached
response with permissive CORS headers can be read by any origin that
the cache later serves it to.
"""
from __future__ import annotations

from cache_analyzer.models import Confidence, Severity
from cache_analyzer.rules.base import CWE200, CWE524, RFC9110_CORS, RFC9111_VARY, cc_evidence, rule

_SENSITIVE_EXPOSED = {"authorization", "set-cookie", "x-user-id", "x-account-id", "x-api-key", "x-csrf-token", "x-xsrf-token", "x-auth-token"}


def _acao(ctx):
    return (ctx.header("access-control-allow-origin") or "").strip()


def _acac(ctx):
    return (ctx.header("access-control-allow-credentials") or "").strip().lower() == "true"


def _browser_cacheable(ctx) -> bool:
    policy = ctx.policy
    return not policy.is_no_store and (policy.max_age_seconds() or 0) >= 0 and policy.raw_cache_control is not None and not policy.is_no_cache


@rule(
    "CCA-100",
    "Wildcard CORS origin on a shared-cacheable, potentially sensitive response",
    "cors",
    Severity.MEDIUM,
    description=(
        "Access-Control-Allow-Origin is '*' on a response that shared caches may store and that shows "
        "sensitivity indicators. Any origin can read the cached response cross-origin."
    ),
    why="A cached wildcard-CORS response is readable by any site a user visits while the entry lives.",
    rec="Restrict CORS to trusted origins and mark user-specific responses 'private' or 'no-store'.",
    headers=["Access-Control-Allow-Origin", "Cache-Control"],
    cwe=[CWE200, CWE524],
    refs=[RFC9110_CORS, RFC9111_VARY],
    tags=["cors", "shared-cache"],
    suggested="Cache-Control: private, no-store",
)
def wildcard_cors_shared(ctx):
    if _acao(ctx) == "*" and ctx.policy.shared_cache_permitted and ctx.is_any_sensitive:
        return {"evidence": ["Access-Control-Allow-Origin: *"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-101",
    "Origin-specific CORS header on a cacheable response without 'Vary: Origin'",
    "cors",
    Severity.MEDIUM,
    description=(
        "The response allows a specific origin (often reflected from the request) and can be cached, "
        "but does not vary on Origin. A shared cache can store the response for one origin and serve "
        "it to another."
    ),
    why="Without Vary: Origin, a cached CORS decision is replayed to every other origin.",
    rec="Add 'Vary: Origin' whenever Access-Control-Allow-Origin depends on the request Origin.",
    headers=["Access-Control-Allow-Origin", "Vary"],
    cwe=[CWE200],
    refs=[RFC9110_CORS, RFC9111_VARY],
    tags=["cors", "cache-key"],
    suggested="Vary: Origin",
    confidence=Confidence.HIGH,
)
def reflected_origin_no_vary(ctx):
    acao = _acao(ctx)
    if acao and acao != "*" and not ctx.policy.vary_has("origin") and _browser_cacheable(ctx):
        return {"evidence": [f"Access-Control-Allow-Origin: {acao}", f"Vary: {ctx.policy.vary or '(missing)'}"], "confidence": Confidence.HIGH}
    return None


@rule(
    "CCA-102",
    "Credentials allowed with a wildcard CORS origin",
    "cors",
    Severity.LOW,
    description="Access-Control-Allow-Credentials: true cannot be combined with a wildcard origin; browsers reject it.",
    why="The combination signals a misconfigured CORS policy; some non-browser clients accept it.",
    rec="Echo a specific trusted origin and add 'Vary: Origin'.",
    headers=["Access-Control-Allow-Origin", "Access-Control-Allow-Credentials"],
    refs=[RFC9110_CORS],
    tags=["cors", "misconfiguration"],
    confidence=Confidence.HIGH,
)
def credentials_wildcard(ctx):
    if _acao(ctx) == "*" and _acac(ctx):
        return {"evidence": ["Access-Control-Allow-Origin: *", "Access-Control-Allow-Credentials: true"]}
    return None


@rule(
    "CCA-103",
    "Credentialed cross-origin access on a shared-cacheable, potentially sensitive response",
    "cors",
    Severity.HIGH,
    description=(
        "The response allows credentialed cross-origin reads from a specific origin, is shared-"
        "cacheable, and shows sensitivity indicators."
    ),
    why="If the cache key does not include the origin and the credential, a cached credentialed response can be replayed cross-origin.",
    rec="Do not share-cache credentialed responses; use 'private' or 'no-store' and 'Vary: Origin'.",
    headers=["Access-Control-Allow-Origin", "Access-Control-Allow-Credentials", "Cache-Control"],
    cwe=[CWE200, CWE524],
    refs=[RFC9110_CORS],
    tags=["cors", "shared-cache", "sensitive"],
    suggested="Cache-Control: private, no-store",
)
def credentialed_shared(ctx):
    acao = _acao(ctx)
    if acao and acao != "*" and _acac(ctx) and ctx.policy.shared_cache_permitted and ctx.is_sensitive:
        return {"evidence": [f"Access-Control-Allow-Origin: {acao}", "Access-Control-Allow-Credentials: true"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-104",
    "CORS headers present without 'Vary: Origin'",
    "cors",
    Severity.LOW,
    description="The response carries CORS headers but does not vary on Origin.",
    why="Any cache between the origin and the client may reuse the CORS decision for a different origin.",
    rec="Add 'Vary: Origin' when the allowed origin depends on the request.",
    headers=["Access-Control-Allow-Origin", "Vary"],
    refs=[RFC9110_CORS, RFC9111_VARY],
    tags=["cors", "cache-key"],
    suggested="Vary: Origin",
)
def cors_no_vary(ctx):
    acao = _acao(ctx)
    if acao and acao != "*" and not ctx.policy.vary_has("origin") and not _browser_cacheable(ctx):
        return {"evidence": [f"Access-Control-Allow-Origin: {acao}", f"Vary: {ctx.policy.vary or '(missing)'}"]}
    return None


@rule(
    "CCA-105",
    "Long CORS preflight cache lifetime on a potentially sensitive endpoint",
    "cors",
    Severity.LOW,
    description="Access-Control-Max-Age is long on an endpoint with sensitivity indicators, so browsers keep the preflight decision for a long time.",
    why="A long preflight cache makes policy changes slow to take effect.",
    rec="Reduce Access-Control-Max-Age for sensitive endpoints.",
    headers=["Access-Control-Max-Age"],
    refs=[RFC9110_CORS],
    tags=["cors", "browser-cache"],
)
def long_preflight(ctx):
    raw = ctx.header("access-control-max-age")
    if not raw or not ctx.is_any_sensitive:
        return None
    try:
        value = int(raw.strip())
    except ValueError:
        return None
    if value > 600:
        return {"evidence": [f"Access-Control-Max-Age: {value}"]}
    return None


@rule(
    "CCA-106",
    "Wildcard CORS methods or headers on a potentially sensitive endpoint",
    "cors",
    Severity.LOW,
    description="Access-Control-Allow-Methods or Access-Control-Allow-Headers uses a wildcard on a sensitive endpoint.",
    why="Broad cross-origin permissions increase the impact of any cached or leaked response.",
    rec="Allow only the methods and headers the endpoint needs.",
    headers=["Access-Control-Allow-Methods", "Access-Control-Allow-Headers"],
    refs=[RFC9110_CORS],
    tags=["cors"],
)
def wildcard_methods(ctx):
    methods = (ctx.header("access-control-allow-methods") or "").strip()
    headers = (ctx.header("access-control-allow-headers") or "").strip()
    if ctx.is_any_sensitive and ("*" in methods or "*" in headers):
        return {"evidence": [f"Access-Control-Allow-Methods: {methods or '(missing)'}", f"Access-Control-Allow-Headers: {headers or '(missing)'}"]}
    return None


@rule(
    "CCA-107",
    "Sensitive headers exposed cross-origin on a cacheable response",
    "cors",
    Severity.MEDIUM,
    description="Access-Control-Expose-Headers lists identity or credential headers on a response that can be cached.",
    why="Exposed headers can be read by any allowed origin from a cached copy.",
    rec="Do not expose credential or identity headers; restrict caching.",
    headers=["Access-Control-Expose-Headers", "Cache-Control"],
    cwe=[CWE200],
    refs=[RFC9110_CORS],
    tags=["cors", "sensitive"],
)
def exposed_headers(ctx):
    raw = ctx.header("access-control-expose-headers")
    if not raw:
        return None
    exposed = {token.strip().lower() for token in raw.split(",")}
    hits = sorted(exposed & _SENSITIVE_EXPOSED)
    if hits and not ctx.policy.is_no_store:
        return {"evidence": [f"Access-Control-Expose-Headers: {raw}"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-108",
    "Authorization allowed in CORS requests on a shared-cacheable response",
    "cors",
    Severity.INFO,
    description="The endpoint accepts an Authorization header cross-origin and may be stored by shared caches.",
    why="Authenticated cross-origin endpoints are high value; confirm the cache key and policy.",
    rec="Verify that shared caching is intended for this authenticated endpoint.",
    headers=["Access-Control-Allow-Headers", "Cache-Control"],
    refs=[RFC9110_CORS],
    tags=["cors", "auth"],
    confidence=Confidence.LOW,
)
def cors_allows_authorization(ctx):
    raw = (ctx.header("access-control-allow-headers") or "").lower()
    if "authorization" in raw and ctx.policy.shared_cache_permitted:
        return {"evidence": [f"Access-Control-Allow-Headers: {ctx.header('access-control-allow-headers')}"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-109",
    "CORS headers on a response served from a shared cache",
    "cors",
    Severity.LOW,
    description="A cached response carries CORS headers; the cache may replay the CORS decision to other origins.",
    why="CORS decisions must be part of the cache key (Vary: Origin) or the response must not be shared.",
    rec="Add 'Vary: Origin' or restrict the response to 'private'.",
    headers=["Access-Control-Allow-Origin", "Vary"],
    refs=[RFC9110_CORS, RFC9111_VARY],
    tags=["cors", "evidence"],
)
def cors_on_hit(ctx):
    if _acao(ctx) and ctx.evidence.is_hit:
        return {"evidence": ctx.evidence.details + [f"Access-Control-Allow-Origin: {_acao(ctx)}"]}
    return None
