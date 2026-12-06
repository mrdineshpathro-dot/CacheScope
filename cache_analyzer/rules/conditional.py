"""
Rule module: conditional requests / 304 handling (CCA-150 .. CCA-159).

These rules require the ``conditional`` probe (``--probe-conditional``):
the tool replays the response's own validator and inspects the 304.
"""
from __future__ import annotations

from cache_analyzer.models import Confidence, Severity
from cache_analyzer.rules.base import CWE524, RFC9111_VALIDATION, cc_evidence, rule

_AUTH_OVERRIDES = {"public", "must-revalidate", "s-maxage"}


def _pair(ctx):
    original = ctx.probe_response("conditional", 0)
    followup = ctx.probe_response("conditional", 1)
    if original is None or followup is None:
        return None, None
    return original, followup


def _is_304(response) -> bool:
    return response is not None and response.status_code == 304


@rule(
    "CCA-150",
    "304 response has no Cache-Control",
    "conditional",
    Severity.LOW,
    description="The 304 response omits Cache-Control, so the stored entry's policy is left unchanged by revalidation.",
    why="A 304 refreshes the stored headers; missing Cache-Control leaves the old policy (or heuristics) in place.",
    rec="Repeat Cache-Control on 304 responses so revalidation can tighten the policy.",
    headers=["Cache-Control"],
    refs=[RFC9111_VALIDATION],
    tags=["conditional", "missing-header"],
    probe="conditional",
    confidence=Confidence.HIGH,
)
def r304_missing_cc(ctx):
    _original, followup = _pair(ctx)
    if _is_304(followup) and followup.get_header("cache-control") is None:
        return {"evidence": ["304 Cache-Control: (missing)"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-151",
    "304 response sets a cookie",
    "conditional",
    Severity.MEDIUM,
    description="The 304 response carries Set-Cookie.",
    why="Caches update stored headers from a 304, so the cookie can be stored with the entry and replayed.",
    rec="Never set cookies on 304 responses.",
    headers=["Set-Cookie"],
    cwe=[CWE524],
    refs=[RFC9111_VALIDATION],
    tags=["conditional", "cookies"],
    probe="conditional",
    confidence=Confidence.HIGH,
)
def r304_sets_cookie(ctx):
    _original, followup = _pair(ctx)
    if _is_304(followup) and followup.has_set_cookie():
        return {"evidence": [f"304 Set-Cookie: {c.name}" for c in followup.cookies]}
    return None


@rule(
    "CCA-152",
    "304 response drops Vary",
    "conditional",
    Severity.LOW,
    description="The 200 response declared Vary but the 304 does not repeat it.",
    why="Some caches replace stored headers from a 304, which can drop the cache-key discrimination.",
    rec="Repeat Vary on 304 responses.",
    headers=["Vary"],
    refs=[RFC9111_VALIDATION],
    tags=["conditional", "cache-key"],
    probe="conditional",
    confidence=Confidence.MEDIUM,
)
def r304_drops_vary(ctx):
    original, followup = _pair(ctx)
    if _is_304(followup) and original.get_header("vary") and not followup.get_header("vary"):
        return {"evidence": [f"200 Vary: {original.get_header('vary')}", "304 Vary: (missing)"]}
    return None


@rule(
    "CCA-153",
    "304 revalidates a potentially sensitive stored response",
    "conditional",
    Severity.LOW,
    description="A stored response with sensitivity indicators was revalidated with 304, so it remains cacheable.",
    why="Confirms that the response is stored and reused; for sensitive content this may be unintended.",
    rec="Use 'no-store' for sensitive responses that should never be stored.",
    headers=["Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111_VALIDATION],
    tags=["conditional", "sensitive"],
    probe="conditional",
)
def r304_sensitive(ctx):
    _original, followup = _pair(ctx)
    if _is_304(followup) and ctx.is_any_sensitive and not ctx.policy.is_no_store:
        return {"evidence": ["304 Not Modified"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-154",
    "304 validator differs from the 200 validator",
    "conditional",
    Severity.INFO,
    description="The ETag on the 304 differs from the ETag on the original response.",
    why="A validator change during revalidation indicates the entity changed or the server generates unstable ETags.",
    rec="Ensure ETags are stable for unchanged content.",
    headers=["ETag"],
    refs=[RFC9111_VALIDATION],
    tags=["conditional", "validators"],
    probe="conditional",
)
def r304_etag_changed(ctx):
    original, followup = _pair(ctx)
    if _is_304(followup):
        first, second = original.get_header("etag"), followup.get_header("etag")
        if first and second and first != second:
            return {"evidence": [f"200 ETag: {first}", f"304 ETag: {second}"]}
    return None


@rule(
    "CCA-155",
    "Server ignored the conditional request",
    "conditional",
    Severity.INFO,
    description="The conditional request returned a full 200 response instead of 304.",
    why="Revalidation is not happening, so caches must transfer the full representation on every refresh.",
    rec="If the response is cacheable, ensure the origin honours If-None-Match / If-Modified-Since.",
    headers=["ETag", "Last-Modified"],
    refs=[RFC9111_VALIDATION],
    tags=["conditional", "performance"],
    probe="conditional",
    confidence=Confidence.LOW,
)
def conditional_ignored(ctx):
    _original, followup = _pair(ctx)
    if followup is not None and followup.status_code == 200:
        return {"evidence": ["Conditional request returned 200 instead of 304"]}
    return None


@rule(
    "CCA-156",
    "304 retains 'public' on potentially sensitive content",
    "conditional",
    Severity.MEDIUM,
    description="The 304 response repeats 'public' on content with sensitivity indicators.",
    why="The stored entry stays shared-cacheable after every revalidation.",
    rec="Use 'private' or 'no-store' for sensitive content, including on 304 responses.",
    headers=["Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111_VALIDATION],
    tags=["conditional", "shared-cache", "sensitive"],
    probe="conditional",
    confidence=Confidence.HIGH,
)
def r304_public(ctx):
    _original, followup = _pair(ctx)
    if _is_304(followup) and ctx.is_any_sensitive:
        cc = (followup.get_header("cache-control") or "").lower()
        if "public" in cc:
            return {"evidence": [f"304 Cache-Control: {followup.get_header('cache-control')}"]}
    return None


@rule(
    "CCA-157",
    "304 response has no validator",
    "conditional",
    Severity.LOW,
    description="The 304 response carries neither ETag nor Last-Modified.",
    why="Without a validator on the 304, caches may not be able to revalidate the entry again.",
    rec="Repeat the validator on 304 responses.",
    headers=["ETag", "Last-Modified"],
    refs=[RFC9111_VALIDATION],
    tags=["conditional", "validators"],
    probe="conditional",
)
def r304_no_validator(ctx):
    _original, followup = _pair(ctx)
    if _is_304(followup) and not followup.get_header("etag") and not followup.get_header("last-modified"):
        return {"evidence": ["304 ETag: (missing)", "304 Last-Modified: (missing)"]}
    return None


@rule(
    "CCA-158",
    "304 for an authenticated request permits shared caching",
    "conditional",
    Severity.HIGH,
    description="The request was authenticated and the 304 response allows shared caching (public, must-revalidate or s-maxage).",
    why="Per RFC 9111 §3.5 this lets shared caches keep serving the authenticated response.",
    rec="Do not allow shared caching of authenticated responses; use 'private, no-store'.",
    headers=["Cache-Control", "Authorization"],
    cwe=[CWE524],
    refs=[RFC9111_VALIDATION],
    tags=["conditional", "auth", "shared-cache"],
    probe="conditional",
    suggested="Cache-Control: private, no-store",
    confidence=Confidence.HIGH,
)
def r304_auth_shared(ctx):
    _original, followup = _pair(ctx)
    if _is_304(followup) and ctx.has_auth:
        cc = (followup.get_header("cache-control") or "").lower()
        if any(directive in cc for directive in _AUTH_OVERRIDES):
            return {"evidence": [f"304 Cache-Control: {followup.get_header('cache-control')}", "Request was authenticated"]}
    return None


@rule(
    "CCA-159",
    "304 response includes a body",
    "conditional",
    Severity.LOW,
    description="The 304 response carries a body or a non-zero Content-Length.",
    why="A 304 must not include a body; some caches mishandle such responses.",
    rec="Ensure the origin sends an empty body for 304 responses.",
    headers=["Content-Length"],
    refs=[RFC9111_VALIDATION],
    tags=["conditional", "malformed"],
    probe="conditional",
)
def r304_body(ctx):
    _original, followup = _pair(ctx)
    if _is_304(followup):
        length = followup.get_header("content-length")
        try:
            has_body = (length is not None and int(length) > 0) or bool(followup.body)
        except ValueError:
            has_body = bool(followup.body)
        if has_body:
            return {"evidence": [f"304 Content-Length: {length}", "304 body present" if followup.body else "304 body absent"]}
    return None
