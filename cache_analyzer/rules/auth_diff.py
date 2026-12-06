"""
Rule module: authenticated vs unauthenticated differential (CCA-160 .. CCA-169).

Requires the ``auth_diff`` probe (``--auth-diff``): the tool issues the same
read-only GET twice -- once without credentials, once with the supplied
auth profile -- and compares the responses.
"""
from __future__ import annotations

from cache_analyzer.models import Confidence, Severity
from cache_analyzer.rules.base import CWE200, CWE524, OWASP_WSTG_CACHE, RFC9111, cc_evidence, rule

PROBE = "auth_diff"


def _data(ctx) -> dict:
    probe = ctx.probe(PROBE)
    return probe.data if probe else {}


@rule(
    "CCA-160",
    "Authenticated and unauthenticated responses are identical and shared-cacheable",
    "auth_diff",
    Severity.MEDIUM,
    description=(
        "The endpoint returns the same status and body with and without credentials, and the response "
        "may be stored by shared caches. Either the content is not identity-dependent, or the "
        "credentials are not being applied to the request."
    ),
    why="If the content is meant to be private, identical unauthenticated output suggests the cache key cannot distinguish users.",
    rec="Confirm whether the endpoint is intentionally public; if not, verify the auth profile is applied and restrict caching.",
    headers=["Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111],
    tags=["auth-diff", "shared-cache"],
    probe=PROBE,
    suggested="Cache-Control: private, no-store",
)
def identical_shared(ctx):
    data = _data(ctx)
    if data.get("same_body") and data.get("same_status") and data.get("auth_shared_cacheable") and data.get("status_auth") == 200:
        return {"evidence": ["Unauthenticated and authenticated bodies are identical", f"HTTP {data.get('status_auth')}"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-161",
    "Identity-dependent response is shared-cacheable",
    "auth_diff",
    Severity.HIGH,
    description=(
        "The authenticated response differs from the unauthenticated one (so it is user-specific) and "
        "its policy permits shared-cache storage."
    ),
    why="A shared cache may store the authenticated representation and serve it to another user.",
    rec="Use 'Cache-Control: private, no-store' for identity-dependent responses.",
    headers=["Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111, OWASP_WSTG_CACHE],
    tags=["auth-diff", "shared-cache", "sensitive"],
    probe=PROBE,
    suggested="Cache-Control: private, no-store",
    confidence=Confidence.HIGH,
)
def identity_dependent_shared(ctx):
    data = _data(ctx)
    if data.get("identity_dependent") and data.get("auth_shared_cacheable"):
        return {"evidence": ["Authenticated body differs from unauthenticated body"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-162",
    "Endpoint returns similar content without credentials",
    "auth_diff",
    Severity.HIGH,
    description=(
        "The unauthenticated request received a 200 response whose body is similar in size to the "
        "authenticated response."
    ),
    why="This suggests the endpoint may not enforce authentication, or serves a near-identical representation to anonymous users.",
    rec="Verify that authentication is enforced on this endpoint. This is a passive observation from two ordinary GET requests.",
    headers=[],
    cwe=[CWE200],
    refs=[OWASP_WSTG_CACHE],
    tags=["auth-diff", "access-control"],
    probe=PROBE,
    confidence=Confidence.MEDIUM,
)
def unauth_similar_body(ctx):
    data = _data(ctx)
    if (
        data.get("status_unauth") == 200
        and data.get("status_auth") == 200
        and data.get("identity_dependent")
        and data.get("similar_body")
    ):
        return {
            "evidence": [
                f"Unauthenticated: HTTP {data.get('status_unauth')}, body length {data.get('unauth_body_length')}",
                f"Authenticated: HTTP {data.get('status_auth')}, body length {data.get('auth_body_length')}",
            ]
        }
    return None


@rule(
    "CCA-163",
    "Session cookie is set only for the authenticated request on a shared-cacheable response",
    "auth_diff",
    Severity.MEDIUM,
    description="The authenticated response sets a session-like cookie and may be shared-cached, while the unauthenticated one does not.",
    why="The cached authenticated entry carries a Set-Cookie header that a shared cache may replay.",
    rec="Do not share-cache responses that set session cookies.",
    headers=["Set-Cookie", "Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111],
    tags=["auth-diff", "cookies", "shared-cache"],
    probe=PROBE,
    suggested="Cache-Control: private, no-store",
)
def auth_cookie_shared(ctx):
    data = _data(ctx)
    if data.get("auth_sets_session_cookie") and not data.get("unauth_sets_session_cookie") and data.get("auth_shared_cacheable"):
        return {"evidence": ["Authenticated response sets a session-like cookie"] + cc_evidence(ctx)}
    return None


@rule(
    "CCA-164",
    "Caching headers differ between authenticated and unauthenticated responses",
    "auth_diff",
    Severity.INFO,
    description="The two responses declare different caching policies.",
    why="Different policies per identity are expected, but worth confirming that the stricter policy applies to the authenticated case.",
    rec="Verify that the authenticated response uses the stricter policy.",
    headers=["Cache-Control"],
    refs=[RFC9111],
    tags=["auth-diff", "awareness"],
    probe=PROBE,
    confidence=Confidence.HIGH,
)
def cache_headers_differ(ctx):
    data = _data(ctx)
    if data.get("cache_headers_differ"):
        return {
            "evidence": [
                f"Unauthenticated Cache-Control: {data.get('unauth_cache_control') or '(missing)'}",
                f"Authenticated Cache-Control: {data.get('auth_cache_control') or '(missing)'}",
            ]
        }
    return None


@rule(
    "CCA-165",
    "Unauthenticated response is cached longer than the authenticated one",
    "auth_diff",
    Severity.MEDIUM,
    description="The anonymous representation has a longer freshness lifetime than the authenticated representation.",
    why="Often correct (public content cached longer), but if the anonymous representation contains any user data it widens exposure.",
    rec="Confirm the anonymous representation contains no user-specific data.",
    headers=["Cache-Control"],
    refs=[RFC9111],
    tags=["auth-diff", "freshness"],
    probe=PROBE,
)
def unauth_longer_lifetime(ctx):
    data = _data(ctx)
    unauth, auth = data.get("unauth_lifetime"), data.get("auth_lifetime")
    if unauth is not None and auth is not None and unauth > auth:
        return {"evidence": [f"Unauthenticated lifetime: {unauth}s", f"Authenticated lifetime: {auth}s"]}
    return None


@rule(
    "CCA-166",
    "Authenticated response varies on Authorization",
    "auth_diff",
    Severity.INFO,
    description="The authenticated response declares 'Vary: Authorization'.",
    why="Safe but fragmenting; consider whether shared caching of this endpoint is appropriate at all.",
    rec="For user-specific content prefer 'private' over Vary-based isolation.",
    headers=["Vary"],
    refs=[RFC9111],
    tags=["auth-diff", "cache-key"],
    probe=PROBE,
)
def auth_vary_authorization(ctx):
    data = _data(ctx)
    if data.get("auth_vary_authorization"):
        return {"evidence": ["Authenticated response: Vary includes Authorization"]}
    return None


@rule(
    "CCA-167",
    "Status code differs between authenticated and unauthenticated requests",
    "auth_diff",
    Severity.INFO,
    description="The endpoint returns a different status code with and without credentials (for example 401 vs 200).",
    why="This is the expected behaviour for a protected endpoint and confirms the auth profile is being applied.",
    rec="No action required; ensure the 401/403 responses are not cacheable.",
    headers=[],
    refs=[RFC9111],
    tags=["auth-diff", "good-practice"],
    probe=PROBE,
    confidence=Confidence.HIGH,
)
def status_differs(ctx):
    data = _data(ctx)
    if data and not data.get("same_status") and not data.get("similar_body"):
        return {"evidence": [f"Unauthenticated: HTTP {data.get('status_unauth')}", f"Authenticated: HTTP {data.get('status_auth')}"]}
    return None


@rule(
    "CCA-168",
    "Auth differential probe could not be completed",
    "auth_diff",
    Severity.INFO,
    description="The auth differential probe failed, so no comparison could be made.",
    why="Without the comparison, identity-dependence could not be assessed.",
    rec="Check credentials and connectivity, then re-run with --auth-diff.",
    headers=[],
    tags=["auth-diff", "probe"],
    confidence=Confidence.LOW,
)
def probe_failed(ctx):
    return None  # Emitted by the analyzer when the probe reports an error.


@rule(
    "CCA-169",
    "Auth differential was inconclusive",
    "auth_diff",
    Severity.INFO,
    description="Neither response was a usable 200, so identity-dependence could not be determined.",
    why="Both requests may have been rejected (for example 401 for both) or the endpoint is unavailable.",
    rec="Verify the auth profile and that the endpoint is reachable.",
    headers=[],
    tags=["auth-diff", "probe"],
    probe=PROBE,
    confidence=Confidence.LOW,
)
def inconclusive(ctx):
    data = _data(ctx)
    if data and data.get("status_auth") != 200 and data.get("status_unauth") != 200:
        return {"evidence": [f"Unauthenticated: HTTP {data.get('status_unauth')}", f"Authenticated: HTTP {data.get('status_auth')}"]}
    return None
