"""
Rule module: protocol probes (CCA-180 .. CCA-189).

Rules for the ``head_diff`` and ``recheck`` probes. The conditional and
auth-diff probes have their own modules.
"""
from __future__ import annotations

from cache_analyzer.models import Confidence, Severity
from cache_analyzer.rules.base import CWE524, RFC9111, rule


@rule(
    "CCA-180",
    "HEAD response omits Cache-Control",
    "probes",
    Severity.LOW,
    description="The HEAD response does not include Cache-Control although the GET response does.",
    why="Some caches store the HEAD response separately; a missing policy there can lead to heuristic caching.",
    rec="Return identical caching headers for HEAD and GET.",
    headers=["Cache-Control"],
    refs=[RFC9111],
    tags=["head", "probe"],
    probe="head_diff",
    confidence=Confidence.HIGH,
)
def head_missing_cc(ctx):
    probe = ctx.probe("head_diff")
    if probe and "cache-control" in (probe.data.get("missing_on_head") or []):
        return {"evidence": ["HEAD response: Cache-Control missing", "GET response: " + (ctx.policy.raw_cache_control or "(missing)")]}
    return None


@rule(
    "CCA-181",
    "HEAD response omits Vary",
    "probes",
    Severity.LOW,
    description="The HEAD response does not include Vary although the GET response does.",
    why="A HEAD entry stored without Vary can be reused for a GET with a different cache key.",
    rec="Return identical Vary headers for HEAD and GET.",
    headers=["Vary"],
    refs=[RFC9111],
    tags=["head", "probe", "cache-key"],
    probe="head_diff",
)
def head_missing_vary(ctx):
    probe = ctx.probe("head_diff")
    if probe and "vary" in (probe.data.get("missing_on_head") or []):
        return {"evidence": [f"GET Vary: {ctx.policy.vary}", "HEAD Vary: (missing)"]}
    return None


@rule(
    "CCA-182",
    "Caching headers differ between HEAD and GET",
    "probes",
    Severity.INFO,
    description="One or more caching headers have different values (or are absent) on the HEAD response.",
    why="Inconsistent metadata between methods can create inconsistent cache entries.",
    rec="Make caching headers identical for HEAD and GET.",
    headers=["Cache-Control", "Expires", "Vary", "ETag", "Last-Modified"],
    refs=[RFC9111],
    tags=["head", "probe"],
    probe="head_diff",
)
def head_headers_differ(ctx):
    probe = ctx.probe("head_diff")
    differ = probe.data.get("cache_headers_differ") if probe else None
    if differ:
        return {"evidence": ["Headers differing between GET and HEAD: " + ", ".join(differ)]}
    return None


@rule(
    "CCA-183",
    "Second request was served from a cache",
    "probes",
    Severity.MEDIUM,
    description="After the re-check delay, edge headers show the response was served from a cache.",
    why="Confirms that the response is actually stored and replayed, not merely cacheable in theory.",
    rec="If the content is user-specific, restrict it with 'private' or 'no-store'.",
    headers=["Cache-Control", "Age"],
    cwe=[CWE524],
    refs=[RFC9111],
    tags=["recheck", "probe", "evidence"],
    probe="recheck",
    confidence=Confidence.HIGH,
)
def recheck_hit(ctx):
    probe = ctx.probe("recheck")
    if not probe:
        return None
    state = probe.data.get("state_after")
    if state in {"hit", "stale"}:
        severity = Severity.MEDIUM if ctx.is_any_sensitive else Severity.INFO
        return {
            "severity": severity,
            "evidence": [probe.summary, f"Age after re-check: {probe.data.get('age_after')}"],
        }
    return None


@rule(
    "CCA-184",
    "Age advanced between requests",
    "probes",
    Severity.INFO,
    description="The Age header increased between the two requests, which is the expected behaviour of a stored response.",
    why="Useful confirmation that a cache is holding the entry.",
    rec="No action required.",
    headers=["Age"],
    refs=[RFC9111],
    tags=["recheck", "probe", "evidence"],
    probe="recheck",
)
def recheck_age_advanced(ctx):
    probe = ctx.probe("recheck")
    if not probe:
        return None
    before, after = probe.data.get("age_before"), probe.data.get("age_after")
    if before is not None and after is not None and after > before:
        return {"evidence": [f"Age {before}s -> {after}s over {probe.data.get('delay_seconds')}s"]}
    return None


@rule(
    "CCA-185",
    "Response body changed between requests",
    "probes",
    Severity.INFO,
    description="The body hash differs between the two requests.",
    why="If the response was cached, a changed body indicates the cache key or TTL is not what the operator expects.",
    rec="Review the cache key and TTL if the content is expected to be stable.",
    headers=["Cache-Control"],
    refs=[RFC9111],
    tags=["recheck", "probe"],
    probe="recheck",
)
def recheck_body_changed(ctx):
    probe = ctx.probe("recheck")
    if probe and probe.data.get("same_body") is False:
        return {"evidence": [probe.summary, "Body hash differs between the two requests"]}
    return None


@rule(
    "CCA-186",
    "Status code changed between requests",
    "probes",
    Severity.INFO,
    description="The status code differs between the two requests.",
    why="A cached error or redirect may be replayed, or the endpoint may be non-deterministic.",
    rec="Review caching of error and redirect responses.",
    headers=["Cache-Control"],
    refs=[RFC9111],
    tags=["recheck", "probe"],
    probe="recheck",
)
def recheck_status_changed(ctx):
    probe = ctx.probe("recheck")
    if probe and probe.data.get("same_status") is False:
        return {"evidence": [probe.summary, "Status code differs between the two requests"]}
    return None
