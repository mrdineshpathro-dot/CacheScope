"""
Rule module: observed cache evidence (CCA-080 .. CCA-089).

These rules turn *inferred* cacheability into *observed* evidence using
RFC 9211 ``Cache-Status``/``Proxy-Status`` and the vendor headers that
edges emit (X-Cache, CF-Cache-Status, Age, Via, X-Cache-Hits...).
"""
from __future__ import annotations

from cache_analyzer.models import Confidence, Severity
from cache_analyzer.rules.base import CWE524, RFC9111, RFC9211, cc_evidence, rule, sens_evidence


def _status_entries(ctx):
    return ctx.policy.cache_status


@rule(
    "CCA-080",
    "Cache-Status reports a cache HIT on potentially sensitive content",
    "cache_status",
    Severity.HIGH,
    description=(
        "An RFC 9211 Cache-Status field reports that a cache served this response (hit), and the "
        "response shows indicators of sensitive or user-specific content."
    ),
    why="This is direct evidence that a cache stored and replayed the response, rather than an inference from headers.",
    rec="Confirm the cache key and policy for this endpoint; restrict with 'private' or 'no-store' if the content is user-specific.",
    headers=["Cache-Status", "Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9211, RFC9111],
    tags=["evidence", "shared-cache", "sensitive"],
    suggested="Cache-Control: private, no-store",
    confidence=Confidence.HIGH,
)
def cache_status_hit(ctx):
    hits = [e for e in _status_entries(ctx) if e.hit]
    if hits and ctx.is_any_sensitive:
        return {
            "severity": Severity.HIGH if ctx.is_highly_sensitive else Severity.MEDIUM,
            "evidence": [f"Cache-Status: {e.describe()}" for e in hits] + sens_evidence(ctx),
        }
    return None


@rule(
    "CCA-081",
    "Cache-Status reports a STALE response",
    "cache_status",
    Severity.MEDIUM,
    description="A cache reports that it served a stale response.",
    why="Stale serving indicates the cache is not revalidating as expected; content may be outdated or withdrawn.",
    rec="Check revalidation settings and add 'must-revalidate' / 'proxy-revalidate' where stale serving is unacceptable.",
    headers=["Cache-Status"],
    refs=[RFC9211, RFC9111],
    tags=["evidence", "stale"],
    confidence=Confidence.HIGH,
)
def cache_status_stale(ctx):
    stale = [e for e in _status_entries(ctx) if e.stale]
    if stale:
        return {"evidence": [f"Cache-Status: {e.describe()}" for e in stale]}
    return None


@rule(
    "CCA-082",
    "Cache-Status TTL exceeds the declared freshness lifetime",
    "cache_status",
    Severity.LOW,
    description="A cache reports a remaining TTL larger than the lifetime the origin declared.",
    why="The edge is retaining the response longer than the origin policy implies, often due to an override rule.",
    rec="Review edge cache rules; align the edge TTL with the origin Cache-Control.",
    headers=["Cache-Status", "Cache-Control"],
    refs=[RFC9211, RFC9111],
    tags=["evidence", "freshness"],
)
def cache_status_ttl(ctx):
    lifetime = ctx.policy.freshness.lifetime
    out = []
    for entry in _status_entries(ctx):
        ttl = entry.ttl
        if ttl is not None and lifetime is not None and ttl > lifetime + 60:
            out.append({"evidence": [f"Cache-Status: {entry.describe()}", f"Declared lifetime: {lifetime}s"]})
    return out or None


@rule(
    "CCA-083",
    "Proxy-Status indicates an intermediary on a potentially sensitive response",
    "cache_status",
    Severity.INFO,
    description="A Proxy-Status header shows that one or more proxies handled a response with sensitivity indicators.",
    why="Every intermediary is a potential cache; confirm each one honours the policy.",
    rec="Review the caching configuration of each proxy in the chain.",
    headers=["Proxy-Status"],
    refs=[RFC9211],
    tags=["evidence", "awareness"],
)
def proxy_status(ctx):
    if ctx.policy.proxy_status and ctx.is_any_sensitive:
        return {"evidence": [f"Proxy-Status: {ctx.policy.proxy_status[:160]}"]}
    return None


@rule(
    "CCA-084",
    "Cache-Status present without recognized parameters",
    "cache_status",
    Severity.INFO,
    description="A Cache-Status entry lists no hit/miss/stale/ttl parameters, so it provides no usable evidence.",
    why="Malformed or minimal Cache-Status values are silently ignored by tooling.",
    rec="Emit at least 'hit' or 'miss' (and 'ttl' where possible).",
    headers=["Cache-Status"],
    refs=[RFC9211],
    tags=["evidence", "malformed"],
    confidence=Confidence.LOW,
)
def cache_status_empty(ctx):
    empty = [e for e in _status_entries(ctx) if not e.params]
    if empty:
        return {"evidence": [f"Cache-Status entry '{entry.cache_name or '(unnamed)'}' has no parameters" for entry in empty]}
    return None


@rule(
    "CCA-085",
    "Edge headers report a cache HIT on potentially sensitive content",
    "cache_status",
    Severity.HIGH,
    description=(
        "Vendor cache headers (X-Cache, CF-Cache-Status, X-Cache-Hits, Age, ...) indicate the response "
        "was served from a cache, and the response shows indicators of sensitive content."
    ),
    why="Observed cache hits on sensitive endpoints are the strongest passive signal of shared-cache exposure.",
    rec="Confirm which cache served the response and review its key and TTL; restrict with 'private' or 'no-store' if user-specific.",
    headers=["X-Cache", "CF-Cache-Status", "Age"],
    cwe=[CWE524],
    refs=[RFC9111],
    tags=["evidence", "shared-cache", "sensitive"],
    suggested="Cache-Control: private, no-store",
    confidence=Confidence.HIGH,
)
def vendor_hit(ctx):
    evidence = ctx.evidence
    if evidence.is_hit and "Cache-Status" not in evidence.sources and ctx.is_any_sensitive:
        return {
            "severity": Severity.HIGH if ctx.is_highly_sensitive else Severity.MEDIUM,
            "evidence": evidence.details + sens_evidence(ctx),
        }
    return None


@rule(
    "CCA-086",
    "Cache MISS observed while the policy permits shared caching",
    "cache_status",
    Severity.INFO,
    description="Edge headers report a cache miss although the policy would allow shared storage.",
    why="Confirms the response is eligible for shared storage; a later request may be served from cache.",
    rec="No action required unless shared caching is unintended.",
    headers=["X-Cache", "CF-Cache-Status", "Cache-Status"],
    refs=[RFC9111, RFC9211],
    tags=["evidence", "awareness"],
)
def vendor_miss(ctx):
    evidence = ctx.evidence
    if evidence.state == "miss" and ctx.policy.shared_cache_permitted and ctx.is_any_sensitive:
        return {"evidence": evidence.details}
    return None


@rule(
    "CCA-087",
    "Positive Age on potentially sensitive content",
    "cache_status",
    Severity.MEDIUM,
    description="The response carries a positive Age, so a cache stored it and served it to this client.",
    why="On sensitive content, a positive Age confirms that a cache is in the path for this endpoint.",
    rec="Identify the cache and review its key; restrict with 'private' or 'no-store' if user-specific.",
    headers=["Age"],
    cwe=[CWE524],
    refs=[RFC9111],
    tags=["evidence", "shared-cache", "sensitive"],
    confidence=Confidence.HIGH,
)
def age_sensitive(ctx):
    age = ctx.policy.age
    if age is not None and age > 0 and ctx.is_any_sensitive:
        return {"evidence": [f"Age: {age}"] + sens_evidence(ctx)}
    return None


@rule(
    "CCA-088",
    "Via header shows an intermediary proxy chain",
    "cache_status",
    Severity.INFO,
    description="The Via header lists one or more proxies that handled the response.",
    why="Each proxy may cache; corporate and ISP proxies are often overlooked.",
    rec="Confirm each intermediary honours Cache-Control for this endpoint.",
    headers=["Via"],
    refs=[RFC9111],
    tags=["evidence", "awareness"],
    confidence=Confidence.HIGH,
)
def via_header(ctx):
    via = ctx.header("via")
    if via and not ctx.is_any_sensitive:
        return {"evidence": [f"Via: {via}"]}
    return None


@rule(
    "CCA-089",
    "Cache evidence contradicts the declared policy",
    "cache_status",
    Severity.MEDIUM,
    description=(
        "Edge headers report that a cache served this response even though the policy forbids shared "
        "storage (no-store, or private without s-maxage)."
    ),
    why="A cache is ignoring or overriding the origin policy, which is exactly the condition that leads to cross-user exposure.",
    rec="Investigate the edge configuration immediately; caches must not store responses marked no-store/private.",
    headers=["Cache-Control", "X-Cache", "Cache-Status", "Age"],
    cwe=[CWE524],
    refs=[RFC9111, RFC9211],
    tags=["evidence", "misconfiguration"],
    confidence=Confidence.HIGH,
)
def evidence_contradiction(ctx):
    policy = ctx.policy
    forbidden = policy.is_no_store or (policy.is_private and policy.s_maxage_seconds() is None)
    if forbidden and ctx.evidence.is_hit:
        return {"evidence": ctx.evidence.details + cc_evidence(ctx)}
    return None
