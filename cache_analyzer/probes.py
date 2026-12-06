"""
Optional multi-request probes.

Every probe issues only ordinary read-only ``GET``/``HEAD`` requests
against the operator's authorized target and is opt-in:

``auth_diff``    same URL without and with credentials; compares responses
``conditional``  replays the response's own validator and inspects the 304
``head_diff``    compares HEAD headers with the GET headers
``recheck``      re-requests after a delay to observe Age / hit transitions
"""
from __future__ import annotations

import hashlib
import time
from typing import Dict, List, Optional

from cache_analyzer.config import AppConfig
from cache_analyzer.fetcher import CookieJar, FetchError, fetch_url, options_from_config
from cache_analyzer.logger import get_logger
from cache_analyzer.models import HttpResponse, ProbeResult
from cache_analyzer.parser import build_cache_policy
from cache_analyzer.scope import RequestBudget, Scope
from cache_analyzer.utils.validators import ValidationError

logger = get_logger()

_CACHE_HEADERS = ("cache-control", "expires", "vary", "etag", "last-modified", "age", "pragma")


def _body_hash(response: HttpResponse) -> Optional[str]:
    if response.body_sha256:
        return response.body_sha256
    if response.body is not None:
        return hashlib.sha256(response.body.encode("utf-8", "replace")).hexdigest()
    return None


def _body_length(response: HttpResponse) -> Optional[int]:
    if response.body_length is not None:
        return response.body_length
    if response.body is not None:
        return len(response.body.encode("utf-8", "replace"))
    return None


def _policy_summary(response: HttpResponse) -> Dict[str, object]:
    policy = build_cache_policy(response.headers, status_code=response.status_code)
    return {
        "cache_control": policy.raw_cache_control,
        "shared_cacheable": policy.shared_cache_permitted,
        "lifetime": policy.freshness.lifetime,
        "state": policy.evidence.state,
        "age": policy.age,
        "vary": policy.vary,
    }


def probe_auth_diff(
    url: str,
    config: AppConfig,
    *,
    auth_headers: Dict[str, str],
    auth_cookies: Dict[str, str],
    scope: Optional[Scope] = None,
    budget: Optional[RequestBudget] = None,
    cookie_jar: Optional[CookieJar] = None,
) -> ProbeResult:
    """Fetch the URL without and with credentials and compare."""
    result = ProbeResult(name="auth_diff")
    if not auth_headers and not auth_cookies:
        result.ok = False
        result.error = (
            "auth-diff needs credentials: pass --auth-profile, --header, --cookie or --bearer-env."
        )
        return result

    try:
        unauth_options = options_from_config(config, scope=scope, budget=budget, cookie_jar=None)
        # The unauthenticated request must carry no credentials at all.
        unauth_options.headers = {
            name: value
            for name, value in unauth_options.headers.items()
            if name.lower() not in {"authorization", "proxy-authorization", "cookie"}
        }
        unauth_options.cookies = {}
        unauth = fetch_url(url, unauth_options)
        auth_options = options_from_config(
            config,
            scope=scope,
            budget=budget,
            cookie_jar=cookie_jar,
            headers=auth_headers,
            cookies=auth_cookies,
        )
        auth = fetch_url(url, auth_options)
    except (FetchError, ValidationError) as exc:
        result.ok = False
        result.error = str(exc)
        return result

    unauth_summary = _policy_summary(unauth)
    auth_summary = _policy_summary(auth)
    unauth_hash, auth_hash = _body_hash(unauth), _body_hash(auth)
    unauth_len, auth_len = _body_length(unauth), _body_length(auth)

    same_body = unauth_hash is not None and unauth_hash == auth_hash
    similar_body = False
    if unauth_len and auth_len:
        ratio = min(unauth_len, auth_len) / max(unauth_len, auth_len)
        similar_body = ratio >= 0.9

    unauth_session = any(c.looks_session_related() for c in unauth.cookies)
    auth_session = any(c.looks_session_related() for c in auth.cookies)
    vary_tokens = (auth_summary["vary"] or "").lower()

    result.responses = [unauth.strip_body(), auth.strip_body()]
    result.data = {
        "status_unauth": unauth.status_code,
        "status_auth": auth.status_code,
        "same_status": unauth.status_code == auth.status_code,
        "same_body": same_body,
        "similar_body": similar_body,
        "identity_dependent": not same_body and unauth.status_code == auth.status_code == 200,
        "unauth_body_length": unauth_len,
        "auth_body_length": auth_len,
        "unauth_shared_cacheable": unauth_summary["shared_cacheable"],
        "auth_shared_cacheable": auth_summary["shared_cacheable"],
        "unauth_lifetime": unauth_summary["lifetime"],
        "auth_lifetime": auth_summary["lifetime"],
        "unauth_cache_control": unauth_summary["cache_control"],
        "auth_cache_control": auth_summary["cache_control"],
        "cache_headers_differ": unauth_summary["cache_control"] != auth_summary["cache_control"],
        "unauth_sets_session_cookie": unauth_session,
        "auth_sets_session_cookie": auth_session,
        "auth_vary_authorization": "authorization" in vary_tokens,
    }
    result.summary = (
        f"unauth HTTP {unauth.status_code} / auth HTTP {auth.status_code}; "
        f"bodies {'identical' if same_body else 'different'}"
    )
    return result


def probe_conditional(
    url: str,
    config: AppConfig,
    base: HttpResponse,
    *,
    scope: Optional[Scope] = None,
    budget: Optional[RequestBudget] = None,
    cookie_jar: Optional[CookieJar] = None,
    headers: Optional[Dict[str, str]] = None,
    cookies: Optional[Dict[str, str]] = None,
) -> ProbeResult:
    """Replay the base response's validator and inspect the 304."""
    result = ProbeResult(name="conditional")
    conditional_headers: Dict[str, str] = {}
    if base.get_header("etag"):
        conditional_headers["If-None-Match"] = base.get_header("etag") or ""
    if base.get_header("last-modified"):
        conditional_headers["If-Modified-Since"] = base.get_header("last-modified") or ""
    if not conditional_headers:
        result.ok = False
        result.error = "The response has no ETag or Last-Modified validator to replay."
        return result

    try:
        options = options_from_config(
            config,
            scope=scope,
            budget=budget,
            cookie_jar=cookie_jar,
            headers={**(headers or {}), **conditional_headers},
            cookies=cookies,
        )
        followup = fetch_url(url, options)
    except (FetchError, ValidationError) as exc:
        result.ok = False
        result.error = str(exc)
        return result

    result.responses = [base.strip_body(), followup.strip_body()]
    result.data = {
        "sent": conditional_headers,
        "status": followup.status_code,
        "not_modified": followup.status_code == 304,
    }
    result.summary = f"conditional request returned HTTP {followup.status_code}"
    return result


def probe_head_diff(
    url: str,
    config: AppConfig,
    base: HttpResponse,
    *,
    scope: Optional[Scope] = None,
    budget: Optional[RequestBudget] = None,
    cookie_jar: Optional[CookieJar] = None,
    headers: Optional[Dict[str, str]] = None,
    cookies: Optional[Dict[str, str]] = None,
) -> ProbeResult:
    """Compare HEAD headers with the GET headers."""
    result = ProbeResult(name="head_diff")
    try:
        options = options_from_config(
            config, "HEAD", scope=scope, budget=budget, cookie_jar=cookie_jar, headers=headers, cookies=cookies
        )
        head = fetch_url(url, options)
    except (FetchError, ValidationError) as exc:
        result.ok = False
        result.error = str(exc)
        return result

    get_names = {name.lower() for name in base.headers}
    head_names = {name.lower() for name in head.headers}
    missing = sorted(get_names - head_names)
    differ = sorted(
        name
        for name in _CACHE_HEADERS
        if (base.get_header(name) or None) != (head.get_header(name) or None)
    )
    result.responses = [base.strip_body(), head.strip_body()]
    result.data = {
        "missing_on_head": missing,
        "cache_headers_differ": differ,
        "head_status": head.status_code,
    }
    result.summary = f"HEAD returned HTTP {head.status_code}; {len(missing)} header(s) missing vs GET"
    return result


def probe_recheck(
    url: str,
    config: AppConfig,
    base: HttpResponse,
    delay_seconds: float,
    *,
    scope: Optional[Scope] = None,
    budget: Optional[RequestBudget] = None,
    cookie_jar: Optional[CookieJar] = None,
    headers: Optional[Dict[str, str]] = None,
    cookies: Optional[Dict[str, str]] = None,
) -> ProbeResult:
    """Re-request after a delay and compare cache state."""
    result = ProbeResult(name="recheck")
    delay = max(0.0, min(float(delay_seconds), 3600.0))
    time.sleep(delay)
    try:
        options = options_from_config(
            config, scope=scope, budget=budget, cookie_jar=cookie_jar, headers=headers, cookies=cookies
        )
        second = fetch_url(url, options)
    except (FetchError, ValidationError) as exc:
        result.ok = False
        result.error = str(exc)
        return result

    before, after = _policy_summary(base), _policy_summary(second)
    result.responses = [base.strip_body(), second.strip_body()]
    result.data = {
        "delay_seconds": delay,
        "age_before": before["age"],
        "age_after": after["age"],
        "state_before": before["state"],
        "state_after": after["state"],
        "same_body": _body_hash(base) == _body_hash(second),
        "same_status": base.status_code == second.status_code,
    }
    result.summary = (
        f"after {delay:.0f}s: state {before['state']} -> {after['state']}, "
        f"Age {before['age']} -> {after['age']}"
    )
    return result


def run_probes(
    url: str,
    config: AppConfig,
    base: HttpResponse,
    *,
    auth_diff: bool = False,
    conditional: bool = False,
    head_diff: bool = False,
    recheck_after: Optional[float] = None,
    auth_headers: Optional[Dict[str, str]] = None,
    auth_cookies: Optional[Dict[str, str]] = None,
    scope: Optional[Scope] = None,
    budget: Optional[RequestBudget] = None,
    cookie_jar: Optional[CookieJar] = None,
) -> List[ProbeResult]:
    """Run the requested probes and return their results."""
    results: List[ProbeResult] = []
    headers = auth_headers or {}
    cookies = auth_cookies or {}
    # Non-auth probes must mirror the request that produced ``base`` so that
    # only the variable under test (method / validator / time) changes.
    base_headers: Dict[str, str] = dict(base.request.headers) if base.request else dict(headers)
    if auth_diff:
        results.append(
            probe_auth_diff(
                url,
                config,
                auth_headers=headers,
                auth_cookies=cookies,
                scope=scope,
                budget=budget,
                cookie_jar=cookie_jar,
            )
        )
    if conditional:
        results.append(
            probe_conditional(url, config, base, scope=scope, budget=budget, cookie_jar=cookie_jar, headers=base_headers, cookies=cookies)
        )
    if head_diff:
        results.append(
            probe_head_diff(url, config, base, scope=scope, budget=budget, cookie_jar=cookie_jar, headers=base_headers, cookies=cookies)
        )
    if recheck_after is not None:
        results.append(
            probe_recheck(url, config, base, recheck_after, scope=scope, budget=budget, cookie_jar=cookie_jar, headers=base_headers, cookies=cookies)
        )
    return results
